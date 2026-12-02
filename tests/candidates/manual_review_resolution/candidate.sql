-- M5 isolated candidate: MANUAL_REVIEW no-valid-payment resolution.
--
-- CAPABILITY-DISABLED BY DESIGN.
-- Schema54 has no common online fence for V3 promotion (asset -> tx) and the
-- V28 matcher (tx -> advisory -> asset -> wallet -> intent -> invoice).  A
-- third writer cannot safely lock both paths.  The named mutation entry point
-- therefore remains an owner-only 55000 stub.  This overlay adds only an
-- immutable offline evidence proposal and a read-only validator candidate.

BEGIN;

SET ROLE w2cpay_table_owner;

CREATE TABLE payments.manual_review_no_valid_payment_proposals_v2 (
    id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
    invoice_id uuid NOT NULL
        REFERENCES payments.invoices(id) ON DELETE RESTRICT,
    review_case_id uuid NOT NULL
        REFERENCES payments.manual_review_cases(id) ON DELETE RESTRICT,
    expected_invoice_version bigint NOT NULL,
    chain_scan_cursor_id uuid NOT NULL
        REFERENCES chain.chain_scan_cursors(id) ON DELETE RESTRICT,
    aggregation_id uuid NOT NULL
        REFERENCES chain.chain_discovery_aggregations_v3(id) ON DELETE RESTRICT,
    promotion_id uuid NOT NULL
        REFERENCES chain.chain_discovery_promotions_v1(id) ON DELETE RESTRICT,
    activation_attestation_id uuid NOT NULL
        REFERENCES chain.chain_production_activation_attestations_v1(id)
        ON DELETE RESTRICT,
    source_a_observation_id uuid NOT NULL
        REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
    source_b_observation_id uuid NOT NULL
        REFERENCES chain.chain_discovery_observations_v3(id) ON DELETE RESTRICT,
    matching_window_through_block bigint NOT NULL,
    watcher_safe_height bigint NOT NULL,
    source_a_terminal_at timestamptz NOT NULL,
    source_b_terminal_at timestamptz NOT NULL,
    checkpoint_from_block bigint NOT NULL,
    checkpoint_through_block bigint NOT NULL,
    checkpoint_first_hash char(64) NOT NULL,
    checkpoint_last_hash char(64) NOT NULL,
    checkpoint_parent_hash char(64) NOT NULL,
    checkpoint_no_gap boolean NOT NULL,
    checkpoint_no_hash_conflict boolean NOT NULL,
    candidate_snapshot_sha256 bytea NOT NULL,
    finality_snapshot_sha256 bytea NOT NULL,
    recovery_snapshot_sha256 bytea NOT NULL,
    proposal_sha256 bytea NOT NULL UNIQUE,
    created_by_user_id uuid NOT NULL
        REFERENCES auth.users(id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CONSTRAINT uq_manual_review_no_valid_payment_proposal_v2
        UNIQUE (invoice_id, expected_invoice_version),
    CONSTRAINT ck_manual_review_no_valid_payment_proposal_versions_v2 CHECK (
        expected_invoice_version >= 1
    ),
    CONSTRAINT ck_manual_review_no_valid_payment_proposal_range_v2 CHECK (
        matching_window_through_block >= 1
        AND watcher_safe_height > matching_window_through_block
        AND checkpoint_from_block >= 1
        AND checkpoint_through_block >= checkpoint_from_block
        AND checkpoint_through_block >= watcher_safe_height
    ),
    CONSTRAINT ck_manual_review_no_valid_payment_proposal_hashes_v2 CHECK (
        checkpoint_first_hash ~ '^[0-9a-f]{64}$'
        AND checkpoint_last_hash ~ '^[0-9a-f]{64}$'
        AND checkpoint_parent_hash ~ '^[0-9a-f]{64}$'
        AND octet_length(candidate_snapshot_sha256) = 32
        AND octet_length(finality_snapshot_sha256) = 32
        AND octet_length(recovery_snapshot_sha256) = 32
        AND octet_length(proposal_sha256) = 32
        AND candidate_snapshot_sha256 <> decode(repeat('00', 32), 'hex')
        AND finality_snapshot_sha256 <> decode(repeat('00', 32), 'hex')
        AND recovery_snapshot_sha256 <> decode(repeat('00', 32), 'hex')
        AND proposal_sha256 <> decode(repeat('00', 32), 'hex')
    ),
    CONSTRAINT ck_manual_review_no_valid_payment_proposal_sources_v2 CHECK (
        source_a_observation_id <> source_b_observation_id
        AND checkpoint_no_gap
        AND checkpoint_no_hash_conflict
    )
);

COMMENT ON TABLE payments.manual_review_no_valid_payment_proposals_v2 IS
    'Disabled M5 offline evidence proposal; not an authorization to mutate an invoice';

CREATE FUNCTION payments.reject_manual_review_no_valid_payment_proposal_mutation_v2()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '42501',
        MESSAGE = 'manual-review no-valid-payment proposal is immutable';
END
$function$;

REVOKE ALL ON FUNCTION payments.reject_manual_review_no_valid_payment_proposal_mutation_v2()
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup;

CREATE TRIGGER trg_reject_manual_review_no_valid_payment_proposal_update_v2
BEFORE UPDATE OR DELETE
ON payments.manual_review_no_valid_payment_proposals_v2
FOR EACH ROW
EXECUTE FUNCTION payments.reject_manual_review_no_valid_payment_proposal_mutation_v2();

CREATE TRIGGER trg_reject_manual_review_no_valid_payment_proposal_truncate_v2
BEFORE TRUNCATE
ON payments.manual_review_no_valid_payment_proposals_v2
FOR EACH STATEMENT
EXECUTE FUNCTION payments.reject_manual_review_no_valid_payment_proposal_mutation_v2();

REVOKE ALL ON TABLE payments.manual_review_no_valid_payment_proposals_v2
FROM PUBLIC, w2cpay_state_owner, w2cpay_api, w2cpay_auth,
     w2cpay_bootstrap, w2cpay_watcher, w2cpay_worker,
     w2cpay_readonly, w2cpay_backup;

-- No runtime writer is intentionally defined.  An offline, separately
-- reviewed evidence builder would be required before this relation can be
-- populated outside the disposable contract fixture.
GRANT SELECT ON payments.manual_review_no_valid_payment_proposals_v2
    TO w2cpay_state_owner;

GRANT SELECT ON
    payments.invoices,
    payments.manual_review_cases,
    payments.payment_allocations,
    payments.payment_reconciliation_findings,
    chain.chain_scan_cursors,
    chain.blockchain_transactions,
    chain.chain_finality_probe_states,
    chain.chain_finality_decisions,
    chain.chain_discovery_aggregations_v3,
    chain.chain_discovery_observations_v3,
    chain.chain_discovery_promotions_v1,
    chain.chain_discovery_recovery_requests_v1,
    chain.chain_discovery_recovery_requests_v2,
    chain.chain_production_activation_attestations_v1,
    chain.chain_production_activation_revocations_v1
TO w2cpay_state_owner;

GRANT CREATE ON SCHEMA payments TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

-- Read-only, offline validator.  It deliberately takes no row locks and is
-- not safe to compose with a live mutation.  A caller must evaluate its
-- result from a quiesced Schema54 snapshot.
CREATE FUNCTION payments.validate_manual_review_no_valid_payment_proposal_v2(
    p_proposal_id uuid
)
RETURNS TABLE (
    result_status text,
    result_reason text,
    result_derived_target_status varchar,
    result_candidate_count bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC'
SET DateStyle = 'ISO, YMD'
SET row_security = on
AS $function$
DECLARE
    p payments.manual_review_no_valid_payment_proposals_v2%ROWTYPE;
    i payments.invoices%ROWTYPE;
    c payments.manual_review_cases%ROWTYPE;
    ag chain.chain_discovery_aggregations_v3%ROWTYPE;
    pr chain.chain_discovery_promotions_v1%ROWTYPE;
    a chain.chain_discovery_observations_v3%ROWTYPE;
    b chain.chain_discovery_observations_v3%ROWTYPE;
    cursor_state chain.chain_scan_cursors%ROWTYPE;
    source_terminal timestamptz;
    target_status varchar(24);
    candidate_count bigint;
BEGIN
    SELECT * INTO p
    FROM payments.manual_review_no_valid_payment_proposals_v2
    WHERE id = p_proposal_id;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'REJECTED', 'PROPOSAL_NOT_FOUND', NULL::varchar, 0::bigint;
        RETURN;
    END IF;

    SELECT * INTO i FROM payments.invoices WHERE id = p.invoice_id;
    SELECT * INTO c FROM payments.manual_review_cases WHERE id = p.review_case_id;
    SELECT * INTO ag FROM chain.chain_discovery_aggregations_v3 WHERE id = p.aggregation_id;
    SELECT * INTO pr FROM chain.chain_discovery_promotions_v1 WHERE id = p.promotion_id;
    SELECT * INTO a FROM chain.chain_discovery_observations_v3 WHERE id = p.source_a_observation_id;
    SELECT * INTO b FROM chain.chain_discovery_observations_v3 WHERE id = p.source_b_observation_id;
    SELECT * INTO cursor_state FROM chain.chain_scan_cursors WHERE id = p.chain_scan_cursor_id;

    IF i.id IS NULL OR c.id IS NULL OR ag.id IS NULL OR pr.id IS NULL
       OR a.id IS NULL OR b.id IS NULL OR cursor_state.id IS NULL
    THEN
        RETURN QUERY SELECT 'REJECTED', 'BOUND_EVIDENCE_MISSING', NULL::varchar, 0::bigint;
        RETURN;
    END IF;

    IF i.chain_asset_id IS DISTINCT FROM ag.chain_asset_id
       OR a.chain_asset_id IS DISTINCT FROM ag.chain_asset_id
       OR b.chain_asset_id IS DISTINCT FROM ag.chain_asset_id
       OR cursor_state.chain_asset_id IS DISTINCT FROM i.chain_asset_id
       OR a.window_id = b.window_id
       OR a.provider_group_id = b.provider_group_id
       OR a.scan_from_block IS DISTINCT FROM ag.scan_from_block
       OR a.scan_through_block IS DISTINCT FROM ag.scan_through_block
       OR b.scan_from_block IS DISTINCT FROM ag.scan_from_block
       OR b.scan_through_block IS DISTINCT FROM ag.scan_through_block
       OR pr.aggregation_id IS DISTINCT FROM ag.id
       OR pr.promoted_through_block IS DISTINCT FROM ag.scan_through_block
       OR p.matching_window_through_block NOT BETWEEN
            ag.scan_from_block AND ag.scan_through_block
       OR p.watcher_safe_height > ag.scan_through_block
       OR p.checkpoint_from_block IS DISTINCT FROM ag.scan_from_block
       OR p.checkpoint_through_block IS DISTINCT FROM ag.scan_through_block
       OR cursor_state.start_block_number IS DISTINCT FROM p.checkpoint_from_block
    THEN
        RETURN QUERY SELECT 'REJECTED', 'DISCOVERY_SCOPE_MISMATCH', NULL::varchar, 0::bigint;
        RETURN;
    END IF;

    IF a.manifest IS DISTINCT FROM b.manifest
       OR a.events IS DISTINCT FROM b.events
       OR pg_catalog.jsonb_typeof(a.manifest -> 'blocks') <> 'array'
       OR pg_catalog.jsonb_array_length(a.manifest -> 'blocks') = 0
    THEN
        RETURN QUERY SELECT 'REJECTED', 'SOURCE_MANIFESTS_NOT_IDENTICAL', NULL::varchar, 0::bigint;
        RETURN;
    END IF;

    SELECT chain.parse_tron_discovery_timestamp_v3(block ->> 'timestamp')
    INTO source_terminal
    FROM pg_catalog.jsonb_array_elements(a.manifest -> 'blocks') block
    ORDER BY (block ->> 'number')::bigint DESC
    LIMIT 1;

    SELECT count(*) INTO candidate_count
    FROM chain.blockchain_transactions t
    WHERE t.chain_asset_id = i.chain_asset_id
      AND t.to_address_canonical = i.payment_address_canonical
      AND t.block_timestamp >= i.created_at
      AND t.block_timestamp <= i.matching_until;

    IF i.invoice_version <> p.expected_invoice_version THEN
        RETURN QUERY SELECT 'REJECTED', 'INVOICE_VERSION_CONFLICT', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF i.status <> 'MANUAL_REVIEW' OR NOT i.review_required
       OR c.invoice_id <> i.id OR c.status NOT IN ('OPEN', 'IN_PROGRESS')
       OR c.merchant_id <> i.merchant_id OR c.store_id <> i.store_id
    THEN
        RETURN QUERY SELECT 'REJECTED', 'MANUAL_REVIEW_BINDING_INVALID', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM payments.payment_reconciliation_findings f
        WHERE f.invoice_id = i.id OR f.manual_review_case_id = c.id
    ) THEN
        RETURN QUERY SELECT 'REJECTED', 'V29_RECONCILIATION_CASE', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF i.received_payment_amount <> 0 OR i.confirmed_payment_amount <> 0
       OR i.received_amount_atomic <> 0 OR i.confirmed_amount_atomic <> 0
       OR i.funding_outcome <> 'NONE'
       OR EXISTS (
           SELECT 1 FROM payments.payment_allocations pa
           WHERE pa.invoice_id = i.id AND pa.status IN ('PROVISIONAL', 'CONFIRMED')
       )
    THEN
        RETURN QUERY SELECT 'REJECTED', 'ACTIVE_PAYMENT_EVIDENCE', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF source_terminal IS NULL
       OR p.source_a_terminal_at IS DISTINCT FROM source_terminal
       OR p.source_b_terminal_at IS DISTINCT FROM source_terminal
       OR p.source_a_terminal_at <= i.matching_until
       OR p.source_b_terminal_at <= i.matching_until
       OR a.id <> ag.source_a_observation_id
       OR b.id <> ag.source_b_observation_id
       OR ag.status <> 'COMMITTED'
       OR pr.aggregation_id <> ag.id
       OR pr.status <> 'PROMOTED'
       OR pr.promoted_through_block < p.watcher_safe_height
       OR pr.activation_attestation_id <> p.activation_attestation_id
       OR cursor_state.chain_asset_id <> i.chain_asset_id
       OR cursor_state.last_committed_through_block < p.watcher_safe_height
       OR cursor_state.last_success_at < source_terminal
    THEN
        RETURN QUERY SELECT 'REJECTED', 'DISCOVERY_PROMOTION_NOT_TERMINAL', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM chain.chain_production_activation_attestations_v1 aa
        WHERE aa.id = p.activation_attestation_id
          AND aa.provider_group_a_id = a.provider_group_id
          AND aa.provider_manifest_a_id = a.provider_manifest_id
          AND aa.provider_group_b_id = b.provider_group_id
          AND aa.provider_manifest_b_id = b.provider_manifest_id
          AND aa.valid_from <= ag.committed_at
          AND aa.valid_until >= ag.committed_at
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_production_activation_revocations_v1 rv
        WHERE rv.attestation_id = p.activation_attestation_id
    ) THEN
        RETURN QUERY SELECT 'REJECTED', 'ACTIVATION_NOT_EXACT_OR_REVOKED', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM chain.chain_discovery_recovery_requests_v1 r1
        WHERE r1.promotion_id = pr.id AND r1.status = 'PENDING'
    ) OR EXISTS (
        SELECT 1 FROM chain.chain_discovery_recovery_requests_v2 r2
        WHERE (r2.blocked_promotion_id = pr.id OR r2.replay_aggregation_id = ag.id)
          AND r2.status IN ('PENDING_APPROVALS', 'APPROVED')
    ) THEN
        RETURN QUERY SELECT 'REJECTED', 'RECOVERY_WORK_PENDING', NULL::varchar, candidate_count;
        RETURN;
    END IF;
    IF EXISTS (
        SELECT 1 FROM chain.blockchain_transactions t
        WHERE t.chain_asset_id = i.chain_asset_id
          AND t.to_address_canonical = i.payment_address_canonical
          AND t.block_timestamp >= i.created_at
          AND t.block_timestamp <= i.matching_until
          AND (t.block_number > p.matching_window_through_block
               OR t.finality_status = 'PENDING'
               OR EXISTS (
                    SELECT 1 FROM chain.chain_finality_decisions d
                    WHERE d.blockchain_transaction_id = t.id AND d.status = 'PENDING'
               )
               OR EXISTS (
                    SELECT 1 FROM chain.chain_finality_probe_states ps
                    WHERE ps.blockchain_transaction_id = t.id
                      AND ps.lease_owner IS NOT NULL
               ))
    ) THEN
        RETURN QUERY SELECT 'REJECTED', 'LATE_OR_PENDING_CHAIN_EVIDENCE', NULL::varchar, candidate_count;
        RETURN;
    END IF;

    target_status := CASE
        WHEN c.opened_from_status = 'CANCELLED' AND c.original_cancellation_valid
            THEN 'CANCELLED'
        WHEN i.expires_at <= pg_catalog.statement_timestamp() THEN 'EXPIRED'
        ELSE 'PENDING'
    END;

    -- This remains structural review output, not safe-through authorization:
    -- proposal digests, target-set fingerprint and impact closure still need
    -- an independent evidence builder/consumer contract.
    RETURN QUERY SELECT 'STRUCTURAL_ONLY', 'NOT_AUTHORIZATION', target_status, candidate_count;
END
$function$;

-- Required name retained as an explicit deployment gate.  It consumes no
-- grant and mutates nothing, including when called by its owner.
CREATE FUNCTION payments.resolve_manual_review_no_valid_payment_v2(
    p_invoice_id uuid,
    p_expected_invoice_version bigint,
    p_actor_user_id uuid,
    p_actor_session_id uuid,
    p_grant_token_hash bytea,
    p_client_binding_hash bytea,
    p_raw_body_hash bytea,
    p_idempotency_key_hash bytea,
    p_request_ip inet,
    p_resolution_code varchar,
    p_reason text
)
RETURNS TABLE (
    out_invoice_id uuid,
    out_invoice_no varchar,
    out_status varchar,
    out_invoice_version bigint,
    out_resolution_id uuid,
    out_replayed boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $function$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '55000',
        MESSAGE = 'M5 capability disabled: Schema54 lacks a common promoter/matcher/manual-resolution fence';
END
$function$;

REVOKE ALL ON FUNCTION payments.validate_manual_review_no_valid_payment_proposal_v2(uuid)
FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
     w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup;
REVOKE ALL ON FUNCTION payments.resolve_manual_review_no_valid_payment_v2(
    uuid, bigint, uuid, uuid, bytea, bytea, bytea, bytea,
    inet, varchar, text
) FROM PUBLIC, w2cpay_api, w2cpay_auth, w2cpay_bootstrap,
       w2cpay_watcher, w2cpay_worker, w2cpay_readonly, w2cpay_backup;
RESET ROLE;
SET ROLE w2cpay_table_owner;
REVOKE CREATE ON SCHEMA payments FROM w2cpay_state_owner;
RESET ROLE;

COMMIT;
