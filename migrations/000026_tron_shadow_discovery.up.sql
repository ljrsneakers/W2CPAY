-- TRON USDT shadow-discovery ingestion boundary.
--
-- This migration deliberately stops before payment matching.  It gives the
-- Watcher a narrow capability to lease a bounded block window, submit a
-- complete contiguous prefix of that window, persist immutable successful
-- TRC20 transfer facts, and initialize independent finality probes.
--
-- It MUST NOT write an Invoice, allocation, state history, manual-review case,
-- or outbox event.  A later migration owns matching and payment transitions.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE chain.chain_scan_cursors (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id)
        ON DELETE RESTRICT,
    scanner_name varchar(64) NOT NULL,
    start_block_number bigint NOT NULL,
    next_block_number bigint NOT NULL,
    rewind_blocks integer NOT NULL DEFAULT 12,
    max_batch_blocks integer NOT NULL DEFAULT 100,
    next_claim_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease_owner uuid,
    lease_generation bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    leased_at timestamptz,
    leased_scan_from_block bigint,
    leased_scan_through_block bigint,
    leased_provider_group_id uuid
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    leased_provider_group_config_version integer,
    leased_provider_id uuid,
    leased_provider_config_version integer,
    leased_endpoint_id uuid,
    leased_endpoint_config_version integer,
    leased_target_count bigint,
    leased_target_fingerprint_sha256 bytea,
    last_failed_endpoint_id uuid
        REFERENCES chain.chain_provider_endpoints(id)
        ON DELETE RESTRICT,
    last_batch_id uuid,
    last_batch_fingerprint_sha256 bytea,
    last_committed_from_block bigint,
    last_committed_through_block bigint,
    last_committed_block_hash char(64),
    last_provider_latest_block bigint,
    last_provider_solidified_block bigint,
    last_event_count integer,
    last_success_at timestamptz,
    consecutive_failures integer NOT NULL DEFAULT 0,
    last_error_at timestamptz,
    last_error_code varchar(64),
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_chain_scan_cursor_asset_scanner UNIQUE (
        chain_asset_id,
        scanner_name
    ),
    CONSTRAINT fk_chain_scan_cursor_provider
        FOREIGN KEY (
            leased_provider_id,
            leased_provider_group_id
        )
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_chain_scan_cursor_endpoint
        FOREIGN KEY (
            leased_endpoint_id,
            leased_provider_id
        )
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_chain_scan_cursor_scanner CHECK (
        scanner_name = 'TRON_USDT_RECEIPTS_V1'
    ),
    CONSTRAINT ck_chain_scan_cursor_numbers CHECK (
        start_block_number >= 1
        AND next_block_number >= start_block_number
        AND next_block_number <= 9223372036854774807
        AND rewind_blocks BETWEEN 0 AND 1000
        AND max_batch_blocks BETWEEN 1 AND 1000
        AND rewind_blocks + max_batch_blocks <= 1000
        AND lease_generation >= 0
        AND lease_generation < 9223372036854775807
        AND consecutive_failures BETWEEN 0 AND 1000000
        AND version >= 1
    ),
    CONSTRAINT ck_chain_scan_cursor_lease CHECK (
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
    CONSTRAINT ck_chain_scan_cursor_last_commit CHECK (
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
    ),
    CONSTRAINT ck_chain_scan_cursor_error CHECK (
        (
            last_error_at IS NULL
            AND last_error_code IS NULL
        )
        OR (
            last_error_at IS NOT NULL
            AND last_error_code ~
                '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
        )
    )
);

CREATE INDEX ix_chain_scan_cursor_due
    ON chain.chain_scan_cursors (
        next_claim_at,
        chain_asset_id,
        id
    );

-- Every accepted batch remains as an idempotency and provenance record.
-- Keeping the ledger separate from the cursor makes a delayed retry safe even
-- after later windows have advanced that cursor.
CREATE TABLE chain.chain_discovery_batches (
    batch_id uuid PRIMARY KEY,
    cursor_id uuid NOT NULL
        REFERENCES chain.chain_scan_cursors(id)
        ON DELETE RESTRICT,
    chain_asset_id uuid NOT NULL
        REFERENCES chain.chain_assets(id)
        ON DELETE RESTRICT,
    provider_group_id uuid NOT NULL
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    provider_group_config_version integer NOT NULL,
    provider_id uuid NOT NULL,
    provider_config_version integer NOT NULL,
    endpoint_id uuid NOT NULL,
    endpoint_config_version integer NOT NULL,
    lease_generation bigint NOT NULL,
    network_identity varchar(128) NOT NULL,
    scan_from_block bigint NOT NULL,
    scan_through_block bigint NOT NULL,
    provider_latest_block bigint NOT NULL,
    provider_solidified_block bigint NOT NULL,
    committed_next_block_number bigint NOT NULL,
    manifest_block_count integer NOT NULL,
    submitted_event_count integer NOT NULL,
    inserted_transaction_count integer NOT NULL,
    replayed_transaction_count integer NOT NULL,
    initialized_probe_count integer NOT NULL,
    batch_fingerprint_sha256 bytea NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_chain_discovery_batch_provider
        FOREIGN KEY (provider_id, provider_group_id)
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_chain_discovery_batch_endpoint
        FOREIGN KEY (endpoint_id, provider_id)
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_chain_discovery_batch_versions CHECK (
        provider_group_config_version >= 1
        AND provider_config_version >= 1
        AND endpoint_config_version >= 1
        AND lease_generation >= 1
    ),
    CONSTRAINT ck_chain_discovery_batch_range CHECK (
        scan_from_block >= 1
        AND scan_through_block >= scan_from_block
        AND provider_latest_block >= scan_through_block
        AND provider_solidified_block BETWEEN
            0 AND provider_latest_block
        AND committed_next_block_number >=
            scan_through_block + 1
        AND manifest_block_count =
            scan_through_block - scan_from_block + 1
        AND manifest_block_count BETWEEN 1 AND 1000
    ),
    CONSTRAINT ck_chain_discovery_batch_counts CHECK (
        submitted_event_count BETWEEN 0 AND 10000
        AND inserted_transaction_count BETWEEN
            0 AND submitted_event_count
        AND replayed_transaction_count BETWEEN
            0 AND submitted_event_count
        AND inserted_transaction_count +
            replayed_transaction_count =
            submitted_event_count
        AND initialized_probe_count BETWEEN 0 AND 50000
    ),
    CONSTRAINT ck_chain_discovery_batch_fingerprint CHECK (
        octet_length(batch_fingerprint_sha256) = 32
    )
);

CREATE INDEX ix_chain_discovery_batch_cursor
    ON chain.chain_discovery_batches (
        cursor_id,
        committed_at DESC
    );

CREATE TRIGGER reject_chain_discovery_batch_update
BEFORE UPDATE OR DELETE ON chain.chain_discovery_batches
FOR EACH ROW
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

CREATE TRIGGER reject_chain_discovery_batch_truncate
BEFORE TRUNCATE ON chain.chain_discovery_batches
FOR EACH STATEMENT
EXECUTE FUNCTION chain.reject_chain_finality_evidence_mutation_v1();

ALTER TABLE chain.blockchain_transactions
    ADD COLUMN discovery_contract_version smallint,
    ADD COLUMN discovery_provider_group_id uuid,
    ADD COLUMN discovery_provider_group_config_version integer,
    ADD COLUMN discovery_provider_id uuid,
    ADD COLUMN discovery_provider_config_version integer,
    ADD COLUMN discovery_endpoint_id uuid,
    ADD COLUMN discovery_endpoint_config_version integer,
    ADD COLUMN discovery_event_fingerprint_sha256 bytea,
    ADD COLUMN raw_response_digest_sha256 bytea,
    ADD COLUMN last_seen_at timestamptz;

ALTER TABLE chain.blockchain_transactions
    ADD CONSTRAINT fk_blockchain_transaction_discovery_group
        FOREIGN KEY (discovery_provider_group_id)
        REFERENCES chain.chain_provider_groups(id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT fk_blockchain_transaction_discovery_provider
        FOREIGN KEY (
            discovery_provider_id,
            discovery_provider_group_id
        )
        REFERENCES chain.chain_providers(id, provider_group_id)
        ON DELETE RESTRICT,
    ADD CONSTRAINT fk_blockchain_transaction_discovery_endpoint
        FOREIGN KEY (
            discovery_endpoint_id,
            discovery_provider_id
        )
        REFERENCES chain.chain_provider_endpoints(id, provider_id)
        ON DELETE RESTRICT,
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

CREATE INDEX ix_blockchain_transactions_discovery_block
    ON chain.blockchain_transactions (
        chain_asset_id,
        block_number,
        event_index
    );

CREATE INDEX ix_blockchain_transactions_pending_finality
    ON chain.blockchain_transactions (
        chain_asset_id,
        block_number,
        id
    )
    WHERE transaction_status = 'SUCCESS'
      AND finality_status = 'PENDING';

-- Strict parser used by the commit boundary.  It accepts exactly UTC
-- RFC3339 with three fractional digits, and returns NULL rather than exposing
-- a cast exception to an untrusted Watcher request.
CREATE FUNCTION chain.parse_tron_discovery_timestamp_v1(
    p_value text
)
RETURNS timestamptz
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
AS $function$
DECLARE
    v_timestamp timestamptz;
BEGIN
    IF p_value IS NULL
       OR p_value !~
          '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$'
    THEN
        RETURN NULL;
    END IF;

    BEGIN
        v_timestamp := p_value::timestamptz;
    EXCEPTION
        WHEN datetime_field_overflow
          OR invalid_datetime_format
        THEN
            RETURN NULL;
    END;

    IF to_char(
           v_timestamp AT TIME ZONE 'UTC',
           'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'
       ) <> p_value
    THEN
        RETURN NULL;
    END IF;

    RETURN v_timestamp;
END
$function$;

-- Deterministic registered-target snapshot.  Address status is intentionally
-- absent: all historical addresses remain discovery targets.  The JSONB array
-- order and field strings are part of the V1 hash contract.
CREATE FUNCTION chain.compute_tron_discovery_target_snapshot_v1(
    p_chain_asset_id uuid
)
RETURNS TABLE (
    result_target_count bigint,
    result_target_fingerprint_sha256 bytea
)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, wallet, public, pg_temp
AS $function$
    SELECT
        count(*)::bigint,
        public.digest(
            pg_catalog.convert_to(
                COALESCE(
                    jsonb_agg(
                        jsonb_build_array(
                            wallet_row.id::text,
                            wallet_row.address,
                            encode(
                                wallet_row.address_canonical,
                                'hex'
                            ),
                            wallet_row.version::text
                        )
                        ORDER BY wallet_row.id
                    ),
                    '[]'::jsonb
                )::text,
                'UTF8'
            ),
            'sha256'
        )
    FROM wallet.wallets AS wallet_row
    WHERE wallet_row.chain_asset_id = p_chain_asset_id
$function$;

-- Read projection for scanner filtering.
--
-- The function intentionally returns every registered wallet for the official
-- asset, including PAUSED, QUARANTINED, and DISABLED wallets.  Those states
-- prevent new assignment; they must never hide an incoming on-chain fact to a
-- previously issued address.
CREATE FUNCTION chain.list_tron_discovery_targets_v1(
    p_chain_asset_id uuid
)
RETURNS TABLE (
    result_wallet_id uuid,
    result_address varchar,
    result_address_canonical bytea,
    result_wallet_version bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, chain, wallet, pg_temp
SET row_security = on
AS $function$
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

    IF p_chain_asset_id IS NULL
       OR NOT EXISTS (
           SELECT 1
           FROM chain.chain_assets AS asset
           WHERE asset.id = p_chain_asset_id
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
       )
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'official TRON USDT chain asset required';
    END IF;

    RETURN QUERY
    SELECT
        wallet_row.id,
        wallet_row.address,
        wallet_row.address_canonical,
        wallet_row.version
    FROM wallet.wallets AS wallet_row
    WHERE wallet_row.chain_asset_id = p_chain_asset_id
    ORDER BY
        wallet_row.id;
END
$function$;

-- Lease contract:
-- * PostgreSQL chooses a configured, due cursor and its provider endpoint.
-- * The owner, never the Watcher, inserts the cursor and chooses start_block.
-- * result_scan_through_block is a leased maximum.  A later commit may submit
--   any non-empty contiguous prefix beginning at result_scan_from_block.
-- * no configured/due/provider-backed cursor produces zero rows.
CREATE FUNCTION chain.claim_tron_discovery_window_v1(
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
    result_provider_group_id uuid,
    result_provider_group_config_version integer,
    result_provider_id uuid,
    result_provider_config_version integer,
    result_endpoint_id uuid,
    result_endpoint_config_version integer,
    result_endpoint_url text,
    result_connect_timeout_ms integer,
    result_request_timeout_ms integer,
    result_max_response_bytes integer,
    result_max_redirects smallint,
    result_auth_scheme varchar,
    result_credential_secret_ref text,
    result_credential_fingerprint_sha256 bytea,
    result_expected_network_identity varchar,
    result_lease_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, chain, pg_temp
SET row_security = on
AS $function$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_cursor record;
    v_scan_from bigint;
    v_scan_through bigint;
    v_block_count integer;
    v_expiry timestamptz;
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
       OR p_scanner_name <> 'TRON_USDT_RECEIPTS_V1'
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
            MESSAGE = 'invalid TRON discovery claim parameters';
    END IF;

    SELECT
        cursor_state.*,
        selected_source.provider_group_id
            AS selected_group_id,
        selected_source.expected_network_identity,
        selected_source.provider_group_config_version
            AS selected_group_config_version,
        selected_source.provider_id AS selected_provider_id,
        selected_source.provider_config_version
            AS selected_provider_config_version,
        selected_source.endpoint_id AS selected_endpoint_id,
        selected_source.endpoint_config_version
            AS selected_endpoint_config_version,
        selected_source.host,
        selected_source.base_path,
        selected_source.connect_timeout_ms,
        selected_source.request_timeout_ms,
        selected_source.max_response_bytes,
        selected_source.max_redirects,
        selected_source.auth_scheme,
        selected_source.credential_secret_ref,
        selected_source.credential_fingerprint_sha256
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    JOIN chain.chain_assets AS asset
      ON asset.id = cursor_state.chain_asset_id
    CROSS JOIN LATERAL (
        SELECT
            provider_group_row.id AS provider_group_id,
            provider_group_row.expected_network_identity,
            provider_group_row.config_version
                AS provider_group_config_version,
            provider_row.id AS provider_id,
            provider_row.config_version AS provider_config_version,
            endpoint_row.id AS endpoint_id,
            endpoint_row.config_version AS endpoint_config_version,
            endpoint_row.host,
            endpoint_row.base_path,
            endpoint_row.connect_timeout_ms,
            endpoint_row.request_timeout_ms,
            endpoint_row.max_response_bytes,
            endpoint_row.max_redirects,
            endpoint_row.auth_scheme,
            endpoint_row.credential_secret_ref,
            endpoint_row.credential_fingerprint_sha256
        FROM chain.chain_provider_groups AS provider_group_row
        JOIN chain.chain_providers AS provider_row
          ON provider_row.provider_group_id =
             provider_group_row.id
        JOIN chain.chain_provider_endpoints AS endpoint_row
          ON endpoint_row.provider_id = provider_row.id
        WHERE provider_group_row.network = asset.network
          AND provider_group_row.chain_id = asset.chain_id
          AND provider_group_row.status = 'ACTIVE'
          AND provider_row.status = 'ACTIVE'
          AND provider_row.purpose IN ('DISCOVERY', 'BOTH')
          AND endpoint_row.status = 'ACTIVE'
          AND endpoint_row.auth_scheme = 'NONE'
          AND endpoint_row.credential_secret_ref IS NULL
          AND endpoint_row.credential_fingerprint_sha256 IS NULL
        ORDER BY
            (
                endpoint_row.id =
                cursor_state.last_failed_endpoint_id
            ) ASC,
            provider_row.priority DESC,
            endpoint_row.priority DESC,
            provider_group_row.id,
            provider_row.id,
            endpoint_row.id
        LIMIT 1
    ) AS selected_source
    WHERE cursor_state.scanner_name = p_scanner_name
      AND cursor_state.next_claim_at <= v_now
      AND (
          cursor_state.lease_owner IS NULL
          OR cursor_state.lease_expires_at <= v_now
      )
      AND cursor_state.lease_generation <
          9223372036854775807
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
    ORDER BY
        cursor_state.next_claim_at,
        cursor_state.id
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
    v_expiry :=
        v_now + make_interval(secs => p_lease_seconds);

    SELECT
        snapshot.result_target_count,
        snapshot.result_target_fingerprint_sha256
    INTO
        v_target_count,
        v_target_fingerprint
    FROM chain.compute_tron_discovery_target_snapshot_v1(
        v_cursor.chain_asset_id
    ) AS snapshot;

    UPDATE chain.chain_scan_cursors AS cursor_state
    SET lease_owner = p_lease_owner,
        lease_generation = cursor_state.lease_generation + 1,
        lease_expires_at = v_expiry,
        leased_at = v_now,
        leased_scan_from_block = v_scan_from,
        leased_scan_through_block = v_scan_through,
        leased_provider_group_id = v_cursor.selected_group_id,
        leased_provider_group_config_version =
            v_cursor.selected_group_config_version,
        leased_provider_id = v_cursor.selected_provider_id,
        leased_provider_config_version =
            v_cursor.selected_provider_config_version,
        leased_endpoint_id = v_cursor.selected_endpoint_id,
        leased_endpoint_config_version =
            v_cursor.selected_endpoint_config_version,
        leased_target_count = v_target_count,
        leased_target_fingerprint_sha256 =
            v_target_fingerprint,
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
        v_cursor.selected_group_id,
        v_cursor.selected_group_config_version,
        v_cursor.selected_provider_id,
        v_cursor.selected_provider_config_version,
        v_cursor.selected_endpoint_id,
        v_cursor.selected_endpoint_config_version,
        'https://' || v_cursor.host || v_cursor.base_path,
        v_cursor.connect_timeout_ms,
        v_cursor.request_timeout_ms,
        v_cursor.max_response_bytes,
        v_cursor.max_redirects,
        v_cursor.auth_scheme,
        v_cursor.credential_secret_ref,
        v_cursor.credential_fingerprint_sha256,
        v_cursor.expected_network_identity,
        v_expiry;
END
$function$;

-- Atomic discovery commit contract.
--
-- p_block_manifest is a JSON array with one object per committed block and
-- exact keys:
--   block_number, block_hash, block_timestamp, page_count, receipt_count,
--   complete, raw_response_digest_sha256.
-- All numeric values are unsigned decimal JSON strings (never JSON numbers);
-- complete is JSON true; timestamps are exact UTC RFC3339 milliseconds.
-- Blocks are strictly contiguous from p_scan_from_block through
-- p_scan_through_block.  block_hash is lowercase 32-byte hex and its first
-- eight bytes encode the TRON block number.
--
-- p_events is an ordered JSON array whose objects have exact keys:
--   txid, event_index, block_number, block_hash, block_timestamp,
--   receipt_success, transfer_topic, token_contract,
--   token_contract_canonical, from_address, to_address,
--   from_address_canonical, to_address_canonical, amount_atomic,
--   raw_response_digest_sha256.
-- Events are strictly ascending by (block_number, txid, event_index).
-- receipt_success must be true, topic/contract must be official TRC20 USDT,
-- and every destination must match both representations of a registered
-- wallet.  Wallet status is deliberately irrelevant to fact discovery.
--
-- raw_response_digest_sha256 is NOT a hash of one HTTP response.  Go computes
-- it as the documented domain-separated SHA256 aggregate of
-- (network_digest || header_digest || transaction_count_digest ||
-- receipts_digest).  Each event repeats
-- its owning block's aggregate, and this function enforces equality.
--
-- The server computes batch and event fingerprints.  It stages and validates
-- the entire request, including conflicts, before inserting anything.
-- Accepted writes are limited to blockchain_transactions, finality probe
-- initialization, the discovery batch ledger, and this cursor.
-- Rejected-result contract is deliberately uniform: cursor/generation echo
-- the inputs and all three counts are zero.  CONFLICT alone returns the
-- non-null server batch fingerprint; its next block is NULL.  STALE_LEASE,
-- STALE_CONFIG, and INVALID_ARGUMENT return NULL next block and fingerprint.
CREATE FUNCTION chain.commit_tron_discovery_window_v1(
    p_cursor_id uuid,
    p_lease_owner uuid,
    p_lease_generation bigint,
    p_batch_id uuid,
    p_provider_group_id uuid,
    p_provider_group_config_version integer,
    p_provider_id uuid,
    p_provider_config_version integer,
    p_endpoint_id uuid,
    p_endpoint_config_version integer,
    p_network_identity varchar,
    p_scan_from_block bigint,
    p_scan_through_block bigint,
    p_latest_block_number bigint,
    p_solidified_block_number bigint,
    p_block_manifest jsonb,
    p_events jsonb
)
RETURNS TABLE (
    result_status text,
    result_cursor_id uuid,
    result_lease_generation bigint,
    result_inserted_transaction_count integer,
    result_replayed_transaction_count integer,
    result_initialized_probe_count integer,
    result_next_block_number bigint,
    result_batch_fingerprint_sha256 bytea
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
    v_policy chain.chain_finality_policies%ROWTYPE;
    v_batch chain.chain_discovery_batches%ROWTYPE;
    v_item jsonb;
    v_manifest_item jsonb;
    v_manifest_keys constant text[] := ARRAY[
        'block_number',
        'block_hash',
        'block_timestamp',
        'page_count',
        'receipt_count',
        'complete',
        'raw_response_digest_sha256'
    ];
    v_event_keys constant text[] := ARRAY[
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
    v_index integer;
    v_manifest_count integer;
    v_event_count integer;
    v_block_number bigint;
    v_event_index integer;
    v_block_timestamp timestamptz;
    v_previous_manifest_timestamp timestamptz;
    v_txid varchar(64);
    v_block_hash varchar(64);
    v_from_canonical bytea;
    v_to_canonical bytea;
    v_contract_canonical bytea;
    v_amount_atomic numeric;
    v_event_fingerprint bytea;
    v_batch_fingerprint bytea;
    v_existing chain.blockchain_transactions%ROWTYPE;
    v_transaction_id uuid;
    v_previous_block bigint;
    v_previous_txid varchar(64);
    v_previous_event_index integer;
    v_inserted integer := 0;
    v_replayed integer := 0;
    v_initialized integer := 0;
    v_row_count integer;
    v_next_block bigint;
    v_last_manifest jsonb;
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
       OR p_batch_id IS NULL
       OR p_provider_group_id IS NULL
       OR p_provider_group_config_version IS NULL
       OR p_provider_group_config_version < 1
       OR p_provider_id IS NULL
       OR p_provider_config_version IS NULL
       OR p_provider_config_version < 1
       OR p_endpoint_id IS NULL
       OR p_endpoint_config_version IS NULL
       OR p_endpoint_config_version < 1
       OR p_network_identity IS NULL
       OR p_scan_from_block IS NULL
       OR p_scan_from_block < 1
       OR p_scan_through_block IS NULL
       OR p_scan_through_block < p_scan_from_block
       OR p_latest_block_number IS NULL
       OR p_latest_block_number < p_scan_through_block
       OR p_solidified_block_number IS NULL
       OR p_solidified_block_number < 0
       OR p_solidified_block_number > p_latest_block_number
       OR p_block_manifest IS NULL
       OR jsonb_typeof(p_block_manifest) <> 'array'
       OR pg_column_size(p_block_manifest) > 1048576
       OR p_events IS NULL
       OR jsonb_typeof(p_events) <> 'array'
       OR pg_column_size(p_events) > 8388608
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    IF p_scan_through_block::numeric -
           p_scan_from_block::numeric + 1 > 1000
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    v_manifest_count := jsonb_array_length(p_block_manifest);
    v_event_count := jsonb_array_length(p_events);

    IF v_manifest_count <>
           p_scan_through_block - p_scan_from_block + 1
       OR v_manifest_count NOT BETWEEN 1 AND 1000
       OR v_event_count NOT BETWEEN 0 AND 10000
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    v_batch_fingerprint := public.digest(
        convert_to(
            jsonb_build_object(
                'contract',
                'w2cpay-tron-discovery-window-v1',
                'cursor_id',
                p_cursor_id::text,
                'batch_id',
                p_batch_id::text,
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
                'network_identity',
                p_network_identity,
                'scan_from_block',
                p_scan_from_block::text,
                'scan_through_block',
                p_scan_through_block::text,
                'latest_block_number',
                p_latest_block_number::text,
                'solidified_block_number',
                p_solidified_block_number::text,
                'block_manifest',
                p_block_manifest,
                'events',
                p_events
            )::text,
            'UTF8'
        ),
        'sha256'
    );

    -- Serialize globally unique batch ids before consulting the ledger.
    PERFORM pg_advisory_xact_lock(
        hashtextextended(p_batch_id::text, 26001)
    );

    SELECT *
    INTO v_batch
    FROM chain.chain_discovery_batches AS batch_state
    WHERE batch_state.batch_id = p_batch_id;

    IF FOUND THEN
        IF v_batch.cursor_id = p_cursor_id
           AND v_batch.batch_fingerprint_sha256 =
               v_batch_fingerprint
        THEN
            RETURN QUERY SELECT
                'REPLAYED'::text,
                v_batch.cursor_id,
                v_batch.lease_generation,
                v_batch.inserted_transaction_count,
                v_batch.replayed_transaction_count,
                v_batch.initialized_probe_count,
                v_batch.committed_next_block_number,
                v_batch.batch_fingerprint_sha256;
        ELSE
            RETURN QUERY SELECT
                'CONFLICT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                v_batch_fingerprint;
        END IF;
        RETURN;
    END IF;

    SELECT *
    INTO v_cursor
    FROM chain.chain_scan_cursors AS cursor_state
    WHERE cursor_state.id = p_cursor_id
    FOR UPDATE;

    IF NOT FOUND
       OR v_cursor.lease_owner IS DISTINCT FROM p_lease_owner
       OR v_cursor.lease_generation <> p_lease_generation
       OR v_cursor.lease_expires_at IS NULL
       OR v_cursor.lease_expires_at <= v_now
       OR v_cursor.leased_scan_from_block IS NULL
       OR v_cursor.leased_scan_through_block IS NULL
    THEN
        RETURN QUERY SELECT
            'STALE_LEASE'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    IF p_scan_from_block <> v_cursor.leased_scan_from_block
       OR p_scan_through_block NOT BETWEEN
          v_cursor.leased_scan_from_block
          AND v_cursor.leased_scan_through_block
    THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    -- Freeze provider eligibility and the target registry before any
    -- configuration revalidation.  These SHARE locks prevent a configuration
    -- or wallet write from committing between the fence and cursor advance.
    LOCK TABLE
        chain.chain_provider_groups,
        chain.chain_providers,
        chain.chain_provider_endpoints,
        wallet.wallets
    IN SHARE MODE;

    IF v_cursor.leased_provider_group_id IS DISTINCT FROM
           p_provider_group_id
       OR v_cursor.leased_provider_group_config_version <>
           p_provider_group_config_version
       OR v_cursor.leased_provider_id IS DISTINCT FROM
           p_provider_id
       OR v_cursor.leased_provider_config_version <>
           p_provider_config_version
       OR v_cursor.leased_endpoint_id IS DISTINCT FROM
           p_endpoint_id
       OR v_cursor.leased_endpoint_config_version <>
           p_endpoint_config_version
       OR NOT EXISTS (
           SELECT 1
           FROM chain.chain_provider_groups AS provider_group
           JOIN chain.chain_providers AS provider_state
             ON provider_state.id = p_provider_id
            AND provider_state.provider_group_id =
                provider_group.id
           JOIN chain.chain_provider_endpoints AS endpoint
             ON endpoint.id = p_endpoint_id
            AND endpoint.provider_id = provider_state.id
           WHERE provider_group.id = p_provider_group_id
             AND provider_group.status = 'ACTIVE'
             AND provider_group.config_version =
                 p_provider_group_config_version
             AND provider_group.network = 'TRON'
             AND provider_group.chain_id = 'mainnet'
             AND provider_group.expected_network_identity =
                 p_network_identity
             AND provider_state.status = 'ACTIVE'
             AND provider_state.purpose IN ('DISCOVERY', 'BOTH')
             AND provider_state.config_version =
                 p_provider_config_version
             AND endpoint.status = 'ACTIVE'
             AND endpoint.config_version =
                 p_endpoint_config_version
             AND endpoint.auth_scheme = 'NONE'
             AND endpoint.credential_secret_ref IS NULL
             AND endpoint.credential_fingerprint_sha256 IS NULL
       )
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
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
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    IF (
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
                AND provider_state.purpose IN ('FINALITY', 'BOTH')
                AND endpoint.status = 'ACTIVE'
          )
    ) < v_policy.required_independent_groups
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    SELECT
        snapshot.result_target_count,
        snapshot.result_target_fingerprint_sha256
    INTO
        v_target_count,
        v_target_fingerprint
    FROM chain.compute_tron_discovery_target_snapshot_v1(
        v_cursor.chain_asset_id
    ) AS snapshot;

    IF v_cursor.leased_target_count IS DISTINCT FROM
           v_target_count
       OR v_cursor.leased_target_fingerprint_sha256 IS DISTINCT FROM
           v_target_fingerprint
    THEN
        RETURN QUERY SELECT
            'STALE_CONFIG'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    -- Validate every manifest element before acquiring event locks or writing.
    FOR v_index IN 0..v_manifest_count - 1 LOOP
        v_item := p_block_manifest -> v_index;

        IF jsonb_typeof(v_item) <> 'object' THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF NOT (v_item ?& v_manifest_keys)
           OR (
               SELECT count(*)
               FROM jsonb_object_keys(v_item)
           ) <> cardinality(v_manifest_keys)
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF jsonb_typeof(v_item -> 'block_number') <>
              'string'
           OR (v_item ->> 'block_number') !~
              '^(0|[1-9][0-9]{0,18})$'
           OR jsonb_typeof(v_item -> 'block_hash') <> 'string'
           OR (v_item ->> 'block_hash') !~
              '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'block_timestamp') <>
              'string'
           OR jsonb_typeof(v_item -> 'page_count') <> 'string'
           OR (v_item ->> 'page_count') !~
              '^[1-9][0-9]{0,6}$'
           OR jsonb_typeof(v_item -> 'receipt_count') <>
              'string'
           OR (v_item ->> 'receipt_count') !~
              '^(0|[1-9][0-9]{0,6})$'
           OR jsonb_typeof(v_item -> 'complete') <> 'boolean'
           OR (v_item -> 'complete') <> 'true'::jsonb
           OR jsonb_typeof(
                  v_item -> 'raw_response_digest_sha256'
              ) <> 'string'
           OR (v_item ->> 'raw_response_digest_sha256') !~
              '^[0-9a-f]{64}$'
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        -- Every cast/decode is separated from the lexical guards above.
        -- PostgreSQL may reorder boolean subexpressions, so combining them
        -- would let an invalid string escape as a cast exception.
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
           OR chain.parse_tron_discovery_timestamp_v1(
                  v_item ->> 'block_timestamp'
              ) IS NULL
           OR chain.parse_tron_discovery_timestamp_v1(
                  v_item ->> 'block_timestamp'
              ) <= '1970-01-01 00:00:00+00'
           OR (v_item ->> 'page_count')::integer > 1000000
           OR (v_item ->> 'receipt_count')::integer > 1000000
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        v_block_timestamp :=
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            );

        IF v_block_timestamp > v_now + interval '5 minutes'
           OR (
               v_previous_manifest_timestamp IS NOT NULL
               AND v_block_timestamp <
                   v_previous_manifest_timestamp
           )
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        v_previous_manifest_timestamp := v_block_timestamp;
    END LOOP;

    v_last_manifest := p_block_manifest -> (v_manifest_count - 1);

    -- First validate the complete event array's exact shape and lexical
    -- contract.  The batch-key uniqueness check below must never cast or
    -- group attacker-controlled malformed fields.
    FOR v_index IN 0..v_event_count - 1 LOOP
        v_item := p_events -> v_index;

        IF jsonb_typeof(v_item) <> 'object' THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF NOT (v_item ?& v_event_keys)
           OR (
               SELECT count(*)
               FROM jsonb_object_keys(v_item)
           ) <> cardinality(v_event_keys)
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF jsonb_typeof(v_item -> 'txid') <> 'string'
           OR (v_item ->> 'txid') !~ '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'event_index') <> 'string'
           OR (v_item ->> 'event_index') !~
              '^(0|[1-9][0-9]{0,9})$'
           OR jsonb_typeof(v_item -> 'block_number') <>
              'string'
           OR (v_item ->> 'block_number') !~
              '^(0|[1-9][0-9]{0,18})$'
           OR jsonb_typeof(v_item -> 'block_hash') <> 'string'
           OR (v_item ->> 'block_hash') !~
              '^[0-9a-f]{64}$'
           OR jsonb_typeof(v_item -> 'block_timestamp') <>
              'string'
           OR jsonb_typeof(v_item -> 'receipt_success') <>
              'boolean'
           OR (v_item -> 'receipt_success') <> 'true'::jsonb
           OR jsonb_typeof(v_item -> 'transfer_topic') <>
              'string'
           OR (v_item ->> 'transfer_topic') <>
              'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
           OR jsonb_typeof(v_item -> 'token_contract') <>
              'string'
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
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        IF (v_item ->> 'event_index')::numeric > 2147483647
           OR (v_item ->> 'block_number')::numeric >
              9223372036854775807
           OR chain.parse_tron_discovery_timestamp_v1(
                  v_item ->> 'block_timestamp'
              ) IS NULL
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;
    END LOOP;

    -- Ordering by (block_number, txid, event_index) alone does not make the
    -- chain event key unique: an attacker could repeat one (txid,event_index)
    -- in a later block.  Every grouped value has passed the strict shape and
    -- lexical checks above.  Duplicate keys are always INVALID_ARGUMENT,
    -- including when that key also exists in the database.
    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_events) AS submitted(event_value)
        GROUP BY
            submitted.event_value ->> 'txid',
            submitted.event_value ->> 'event_index'
        HAVING count(*) > 1
    ) THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    -- receipt_count is the provider's number of transaction receipts for the
    -- block, not the number of Transfer logs.  One transaction may emit
    -- multiple logs, but the count must cover every distinct submitted txid;
    -- in particular, a zero-receipt block cannot contain an event.
    IF EXISTS (
        SELECT 1
        FROM jsonb_array_elements(p_block_manifest)
             AS manifest(block_value)
        CROSS JOIN LATERAL (
            SELECT count(
                       DISTINCT submitted.event_value ->> 'txid'
                   ) AS distinct_transaction_count
            FROM jsonb_array_elements(p_events)
                 AS submitted(event_value)
            WHERE submitted.event_value ->> 'block_number' =
                  manifest.block_value ->> 'block_number'
        ) AS submitted_count
        WHERE (manifest.block_value ->> 'receipt_count')::integer <
              submitted_count.distinct_transaction_count
    ) THEN
        RETURN QUERY SELECT
            'INVALID_ARGUMENT'::text,
            p_cursor_id,
            p_lease_generation,
            0,
            0,
            0,
            NULL::bigint,
            NULL::bytea;
        RETURN;
    END IF;

    -- Now validate block/manifest/target semantics and every existing-event
    -- conflict.  Advisory locks follow strict event order and close the
    -- cross-cursor unique-key race.
    FOR v_index IN 0..v_event_count - 1 LOOP
        v_item := p_events -> v_index;
        v_txid := v_item ->> 'txid';
        v_event_index := (v_item ->> 'event_index')::integer;
        v_block_number := (v_item ->> 'block_number')::bigint;

        IF v_block_number NOT BETWEEN
              p_scan_from_block AND p_scan_through_block
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        v_block_hash := v_item ->> 'block_hash';
        v_block_timestamp :=
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            );
        v_contract_canonical := decode(
            v_item ->> 'token_contract_canonical',
            'hex'
        );
        v_from_canonical := decode(
            v_item ->> 'from_address_canonical',
            'hex'
        );
        v_to_canonical := decode(
            v_item ->> 'to_address_canonical',
            'hex'
        );
        v_amount_atomic :=
            (v_item ->> 'amount_atomic')::numeric;
        v_manifest_item :=
            p_block_manifest ->
            (v_block_number - p_scan_from_block)::integer;

        IF v_manifest_item ->> 'block_hash' <> v_block_hash
           OR v_manifest_item ->> 'block_timestamp' <>
              v_item ->> 'block_timestamp'
           OR v_manifest_item ->>
              'raw_response_digest_sha256' <>
              v_item ->> 'raw_response_digest_sha256'
           OR (
               v_previous_block IS NOT NULL
               AND (
                   v_block_number,
                   v_txid::text,
                   v_event_index
               ) <= (
                   v_previous_block,
                   v_previous_txid::text,
                   v_previous_event_index
               )
           )
           OR NOT EXISTS (
               SELECT 1
               FROM wallet.wallets AS wallet_row
               WHERE wallet_row.chain_asset_id =
                     v_cursor.chain_asset_id
                 AND wallet_row.address =
                     v_item ->> 'to_address'
                 AND wallet_row.address_canonical =
                     v_to_canonical
           )
        THEN
            RETURN QUERY SELECT
                'INVALID_ARGUMENT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                NULL::bytea;
            RETURN;
        END IF;

        v_event_fingerprint :=
            chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                v_txid,
                v_event_index,
                v_block_number,
                v_block_hash,
                v_block_timestamp,
                v_contract_canonical,
                v_from_canonical,
                v_to_canonical,
                v_amount_atomic
            );

        PERFORM pg_advisory_xact_lock(
            hashtextextended(
                'TRON:' || v_txid || ':' || v_event_index::text,
                26002
            )
        );

        SELECT *
        INTO v_existing
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.network = 'TRON'
          AND transaction_state.txid = v_txid
          AND transaction_state.event_index = v_event_index
        FOR UPDATE;

        IF FOUND
           AND (
               v_existing.chain_asset_id IS DISTINCT FROM
                   v_cursor.chain_asset_id
               OR v_existing.block_number IS DISTINCT FROM
                   v_block_number
               OR v_existing.block_hash IS DISTINCT FROM
                   v_block_hash
               OR v_existing.block_timestamp IS DISTINCT FROM
                   v_block_timestamp
               OR v_existing.token_contract IS DISTINCT FROM
                   (v_item ->> 'token_contract')
               OR v_existing.from_address IS DISTINCT FROM
                   (v_item ->> 'from_address')
               OR v_existing.to_address IS DISTINCT FROM
                   (v_item ->> 'to_address')
               OR v_existing.from_address_canonical IS DISTINCT FROM
                   v_from_canonical
               OR v_existing.to_address_canonical IS DISTINCT FROM
                   v_to_canonical
               OR v_existing.amount IS DISTINCT FROM
                   v_amount_atomic / 1000000
               OR v_existing.amount_atomic IS DISTINCT FROM
                   v_amount_atomic
               OR v_existing.transaction_status IS DISTINCT FROM
                   'SUCCESS'
               OR v_existing.discovery_contract_version
                  IS DISTINCT FROM 1
               OR v_existing.discovery_provider_group_id IS NULL
               OR v_existing.discovery_provider_group_config_version
                  IS NULL
               OR v_existing.discovery_provider_id IS NULL
               OR v_existing.discovery_provider_config_version IS NULL
               OR v_existing.discovery_endpoint_id IS NULL
               OR v_existing.discovery_endpoint_config_version IS NULL
               OR v_existing.discovery_event_fingerprint_sha256
                  IS DISTINCT FROM v_event_fingerprint
               OR v_existing.raw_response_digest_sha256
                  IS DISTINCT FROM decode(
                      v_item ->> 'raw_response_digest_sha256',
                      'hex'
                  )
               OR v_existing.last_seen_at IS NULL
           )
        THEN
            RETURN QUERY SELECT
                'CONFLICT'::text,
                p_cursor_id,
                p_lease_generation,
                0,
                0,
                0,
                NULL::bigint,
                v_batch_fingerprint;
            RETURN;
        END IF;

        v_previous_block := v_block_number;
        v_previous_txid := v_txid;
        v_previous_event_index := v_event_index;
    END LOOP;

    -- The entire payload is valid and all event-key locks are held.  Only now
    -- may the function create or touch discovery state.
    FOR v_index IN 0..v_event_count - 1 LOOP
        v_item := p_events -> v_index;
        v_txid := v_item ->> 'txid';
        v_event_index := (v_item ->> 'event_index')::integer;
        v_block_number := (v_item ->> 'block_number')::bigint;
        v_block_hash := v_item ->> 'block_hash';
        v_block_timestamp :=
            chain.parse_tron_discovery_timestamp_v1(
                v_item ->> 'block_timestamp'
            );
        v_contract_canonical := decode(
            v_item ->> 'token_contract_canonical',
            'hex'
        );
        v_from_canonical := decode(
            v_item ->> 'from_address_canonical',
            'hex'
        );
        v_to_canonical := decode(
            v_item ->> 'to_address_canonical',
            'hex'
        );
        v_amount_atomic :=
            (v_item ->> 'amount_atomic')::numeric;
        v_event_fingerprint :=
            chain.compute_tron_usdt_transfer_event_fingerprint_v1(
                v_txid,
                v_event_index,
                v_block_number,
                v_block_hash,
                v_block_timestamp,
                v_contract_canonical,
                v_from_canonical,
                v_to_canonical,
                v_amount_atomic
            );

        SELECT *
        INTO v_existing
        FROM chain.blockchain_transactions AS transaction_state
        WHERE transaction_state.network = 'TRON'
          AND transaction_state.txid = v_txid
          AND transaction_state.event_index = v_event_index
        FOR UPDATE;

        IF FOUND THEN
            -- This was checked before the write phase and existing rows were
            -- locked there.  Check again defensively; an impossible drift is
            -- an exception so PostgreSQL rolls back earlier inserts from this
            -- same function statement instead of committing a partial batch.
            IF v_existing.chain_asset_id IS DISTINCT FROM
                   v_cursor.chain_asset_id
               OR v_existing.block_number IS DISTINCT FROM
                   v_block_number
               OR v_existing.block_hash IS DISTINCT FROM
                   v_block_hash
               OR v_existing.block_timestamp IS DISTINCT FROM
                   v_block_timestamp
               OR v_existing.token_contract IS DISTINCT FROM
                   (v_item ->> 'token_contract')
               OR v_existing.from_address IS DISTINCT FROM
                   (v_item ->> 'from_address')
               OR v_existing.to_address IS DISTINCT FROM
                   (v_item ->> 'to_address')
               OR v_existing.from_address_canonical IS DISTINCT FROM
                   v_from_canonical
               OR v_existing.to_address_canonical IS DISTINCT FROM
                   v_to_canonical
               OR v_existing.amount IS DISTINCT FROM
                   v_amount_atomic / 1000000
               OR v_existing.amount_atomic IS DISTINCT FROM
                   v_amount_atomic
               OR v_existing.transaction_status IS DISTINCT FROM
                   'SUCCESS'
               OR v_existing.discovery_contract_version
                  IS DISTINCT FROM 1
               OR v_existing.discovery_provider_group_id IS NULL
               OR v_existing.discovery_provider_group_config_version
                  IS NULL
               OR v_existing.discovery_provider_id IS NULL
               OR v_existing.discovery_provider_config_version IS NULL
               OR v_existing.discovery_endpoint_id IS NULL
               OR v_existing.discovery_endpoint_config_version IS NULL
               OR v_existing.discovery_event_fingerprint_sha256
                  IS DISTINCT FROM v_event_fingerprint
               OR v_existing.raw_response_digest_sha256
                  IS DISTINCT FROM decode(
                      v_item ->> 'raw_response_digest_sha256',
                      'hex'
                  )
               OR v_existing.last_seen_at IS NULL
            THEN
                RAISE EXCEPTION USING
                    ERRCODE = '40001',
                    MESSAGE =
                        'transaction immutable fields drifted after discovery validation';
            END IF;

            v_transaction_id := v_existing.id;
            UPDATE chain.blockchain_transactions AS transaction_state
            SET last_seen_at = greatest(
                    transaction_state.last_seen_at,
                    v_now
                )
            WHERE transaction_state.id = v_transaction_id;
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
                v_txid,
                v_event_index,
                v_block_number,
                v_block_hash,
                v_item ->> 'token_contract',
                v_item ->> 'from_address',
                v_item ->> 'to_address',
                v_from_canonical,
                v_to_canonical,
                v_amount_atomic / 1000000,
                v_amount_atomic,
                'SUCCESS',
                'OBSERVED',
                'PENDING',
                'UNMATCHED',
                v_block_timestamp,
                jsonb_build_object(
                    'contract',
                    'w2cpay-tron-discovery-event-v1',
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
                    'event_fingerprint_sha256',
                    encode(v_event_fingerprint, 'hex'),
                    'raw_response_digest_sha256',
                    v_item ->> 'raw_response_digest_sha256'
                ),
                v_now,
                v_now,
                1,
                p_provider_group_id,
                p_provider_group_config_version,
                p_provider_id,
                p_provider_config_version,
                p_endpoint_id,
                p_endpoint_config_version,
                v_event_fingerprint,
                decode(
                    v_item ->> 'raw_response_digest_sha256',
                    'hex'
                ),
                v_now
            )
            RETURNING id
            INTO v_transaction_id;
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

    INSERT INTO chain.chain_discovery_batches (
        batch_id,
        cursor_id,
        chain_asset_id,
        provider_group_id,
        provider_group_config_version,
        provider_id,
        provider_config_version,
        endpoint_id,
        endpoint_config_version,
        lease_generation,
        network_identity,
        scan_from_block,
        scan_through_block,
        provider_latest_block,
        provider_solidified_block,
        committed_next_block_number,
        manifest_block_count,
        submitted_event_count,
        inserted_transaction_count,
        replayed_transaction_count,
        initialized_probe_count,
        batch_fingerprint_sha256,
        committed_at
    ) VALUES (
        p_batch_id,
        p_cursor_id,
        v_cursor.chain_asset_id,
        p_provider_group_id,
        p_provider_group_config_version,
        p_provider_id,
        p_provider_config_version,
        p_endpoint_id,
        p_endpoint_config_version,
        p_lease_generation,
        p_network_identity,
        p_scan_from_block,
        p_scan_through_block,
        p_latest_block_number,
        p_solidified_block_number,
        greatest(
            v_cursor.next_block_number,
            p_scan_through_block + 1
        ),
        v_manifest_count,
        v_event_count,
        v_inserted,
        v_replayed,
        v_initialized,
        v_batch_fingerprint,
        v_now
    );

    UPDATE chain.chain_scan_cursors AS cursor_state
    SET next_block_number = greatest(
            cursor_state.next_block_number,
            p_scan_through_block + 1
        ),
        next_claim_at = v_now,
        lease_owner = NULL,
        lease_expires_at = NULL,
        leased_at = NULL,
        leased_scan_from_block = NULL,
        leased_scan_through_block = NULL,
        leased_provider_group_id = NULL,
        leased_provider_group_config_version = NULL,
        leased_provider_id = NULL,
        leased_provider_config_version = NULL,
        leased_endpoint_id = NULL,
        leased_endpoint_config_version = NULL,
        leased_target_count = NULL,
        leased_target_fingerprint_sha256 = NULL,
        last_failed_endpoint_id = NULL,
        last_batch_id = p_batch_id,
        last_batch_fingerprint_sha256 = v_batch_fingerprint,
        last_committed_from_block = p_scan_from_block,
        last_committed_through_block = p_scan_through_block,
        last_committed_block_hash =
            v_last_manifest ->> 'block_hash',
        last_provider_latest_block = p_latest_block_number,
        last_provider_solidified_block =
            p_solidified_block_number,
        last_event_count = v_event_count,
        last_success_at = v_now,
        consecutive_failures = 0,
        last_error_at = NULL,
        last_error_code = NULL,
        version = cursor_state.version + 1,
        updated_at = v_now
    WHERE cursor_state.id = p_cursor_id
    RETURNING cursor_state.next_block_number
    INTO v_next_block;

    RETURN QUERY SELECT
        'COMMITTED'::text,
        p_cursor_id,
        p_lease_generation,
        v_inserted,
        v_replayed,
        v_initialized,
        v_next_block,
        v_batch_fingerprint;
END
$function$;

-- Failure completion is generation-fenced exactly like success.  It never
-- advances the cursor and never writes a chain/payment fact.
CREATE FUNCTION chain.fail_tron_discovery_window_v1(
    p_cursor_id uuid,
    p_lease_owner uuid,
    p_lease_generation bigint,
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
       OR p_error_code IS NULL
       OR p_error_code !~
          '^[A-Z0-9][A-Z0-9_.:-]{0,63}$'
       OR p_retry_after_seconds IS NULL
       OR p_retry_after_seconds NOT BETWEEN 1 AND 3600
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

    IF NOT FOUND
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
        ELSE least(
            v_cursor.consecutive_failures + 1,
            1000000
        )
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
        leased_provider_group_id = NULL,
        leased_provider_group_config_version = NULL,
        leased_provider_id = NULL,
        leased_provider_config_version = NULL,
        leased_endpoint_id = NULL,
        leased_endpoint_config_version = NULL,
        leased_target_count = NULL,
        leased_target_fingerprint_sha256 = NULL,
        last_failed_endpoint_id = CASE
            WHEN p_error_code = 'HEAD_NOT_READY'
                THEN cursor_state.last_failed_endpoint_id
            ELSE cursor_state.leased_endpoint_id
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

COMMENT ON TABLE chain.chain_scan_cursors IS
    'Owner-configured TRON discovery checkpoint with generation-fenced bounded leases';
COMMENT ON TABLE chain.chain_discovery_batches IS
    'Immutable successful discovery batch fingerprints for delayed idempotent replay and conflict detection';
COMMENT ON COLUMN chain.blockchain_transactions.raw_response_digest_sha256 IS
    'Domain-separated aggregate of network, header, transaction-count, and receipts digests; not one HTTP response body hash';
COMMENT ON FUNCTION chain.list_tron_discovery_targets_v1(uuid) IS
    'Narrow Watcher projection of every registered wallet for official TRON USDT, independent of assignment status';
COMMENT ON FUNCTION chain.compute_tron_discovery_target_snapshot_v1(uuid) IS
    'Private deterministic count/hash of all registered target ids, addresses, canonical addresses, and versions';
COMMENT ON FUNCTION chain.claim_tron_discovery_window_v1(
    varchar,
    uuid,
    integer,
    integer
) IS
    'Claims an owner-configured bounded window; returned through block is a maximum and commit may submit a contiguous prefix';
COMMENT ON FUNCTION chain.commit_tron_discovery_window_v1(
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
) IS
    'Atomically validates strict manifest/events JSON, persists only chain facts and finality probes, and never matches or changes a payment';
COMMENT ON FUNCTION chain.fail_tron_discovery_window_v1(
    uuid,
    uuid,
    bigint,
    varchar,
    integer
) IS
    'Generation-fenced discovery failure completion; clears lease without advancing the checkpoint';

REVOKE ALL PRIVILEGES ON TABLE
    chain.chain_scan_cursors,
    chain.chain_discovery_batches
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup;

-- Replace the v4 broad wallet visibility with the exact discovery target
-- projection.  Statuses and merchant associations remain private.
REVOKE SELECT ON TABLE
    wallet.wallets,
    wallet.store_wallets,
    wallet.wallet_compliance_checks
FROM w2cpay_watcher;

GRANT SELECT ON TABLE
    chain.chain_scan_cursors,
    chain.chain_discovery_batches
TO w2cpay_backup;

REVOKE ALL PRIVILEGES ON FUNCTION
    chain.parse_tron_discovery_timestamp_v1(text),
    chain.compute_tron_discovery_target_snapshot_v1(uuid),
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
    )
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_rate_ingestor,
     w2cpay_finality_attestor, w2cpay_state_owner,
     w2cpay_readonly, w2cpay_backup
CASCADE;

GRANT EXECUTE ON FUNCTION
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
    )
TO w2cpay_watcher;

RESET ROLE;

COMMIT;
