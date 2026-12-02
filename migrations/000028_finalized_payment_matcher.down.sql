-- Evidence-aware rollback for the finalized exact matcher.
--
-- Schema-only rollback is allowed only before V28 has produced a settlement
-- fact.  Once an allocation/history/outbox fact exists, removing its proof or
-- its commit-time guards would make the money ledger less trustworthy.

BEGIN;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    chain.blockchain_transactions,
    chain.chain_dual_discovery_batches,
    payments.invoices,
    payments.payment_allocations,
    payments.invoice_status_history,
    infra.outbox_events
IN ACCESS EXCLUSIVE MODE;

DO $refuse_v28_evidence_loss$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.payment_allocations
        WHERE match_contract_version = 1
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.blockchain_transactions
        WHERE match_status = 'ALLOCATED'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.invoice_status_history
        WHERE reason_code IN (
            'V28_FINALIZED_EXACT_DETECTED',
            'V28_FINALIZED_EXACT_CONFIRMING',
            'V28_FINALIZED_EXACT_PAID'
        )
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM infra.outbox_events
        WHERE payload ->> 'match_contract_version' = '1'
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V28 settlement evidence exists; refusing destructive rollback';
    END IF;
END
$refuse_v28_evidence_loss$;

DROP TRIGGER IF EXISTS
    trg_serialize_v28_discovery_conflict
ON chain.chain_dual_discovery_batches;
DROP TRIGGER IF EXISTS
    trg_serialize_v28_shared_discovery_fact
ON chain.chain_dual_discovery_event_decisions;
DROP TRIGGER IF EXISTS
    trg_guard_v28_payment_allocation_mutation
ON payments.payment_allocations;
DROP TRIGGER IF EXISTS
    trg_guard_v28_payment_allocation_truncate
ON payments.payment_allocations;
DROP TRIGGER IF EXISTS
    ct_assert_v28_payment_allocation
ON payments.payment_allocations;
DROP TRIGGER IF EXISTS
    ct_assert_v28_transaction_allocation
ON chain.blockchain_transactions;
DROP TRIGGER IF EXISTS
    ct_assert_v28_invoice_funding
ON payments.invoices;

RESET ROLE;
SET ROLE w2cpay_state_owner;

DROP FUNCTION IF EXISTS
    payments.process_finalized_tron_exact_matches_v1(integer);
DROP FUNCTION IF EXISTS
    chain.process_pending_finality_for_matcher_v1(integer);
DROP FUNCTION IF EXISTS
    payments.record_v28_exact_transition_facts_v1(
        uuid, varchar, uuid, uuid, varchar, varchar
    );
DROP FUNCTION IF EXISTS
    payments.compute_finalized_exact_match_evidence_v1(
        uuid, uuid, uuid, uuid, uuid, uuid
    );
DROP FUNCTION IF EXISTS
    payments.assert_v28_invoice_funding_v1();
DROP FUNCTION IF EXISTS
    chain.assert_v28_transaction_allocation_v1();
DROP FUNCTION IF EXISTS
    payments.assert_v28_payment_allocation_v1();
DROP FUNCTION IF EXISTS
    payments.guard_v28_payment_allocation_mutation_v1();
DROP FUNCTION IF EXISTS
    chain.serialize_v28_discovery_conflict_v1();
DROP FUNCTION IF EXISTS
    chain.serialize_v28_shared_discovery_fact_v1();
DROP FUNCTION IF EXISTS
    payments.invoice_has_competing_finalized_exact_transfer_v1(
        uuid, uuid
    );
DROP FUNCTION IF EXISTS
    chain.payment_fact_has_conflict_v1(uuid, uuid, uuid);

RESET ROLE;
SET ROLE w2cpay_table_owner;

DROP INDEX IF EXISTS
    payments.uq_v28_exact_reservation_allocation;
DROP INDEX IF EXISTS
    chain.ix_blockchain_transactions_matcher_ready_v28;

ALTER TABLE payments.payment_allocations
    DROP CONSTRAINT IF EXISTS
        fk_payment_allocation_reservation_v28,
    DROP CONSTRAINT IF EXISTS
        fk_payment_allocation_discovery_batch_v28,
    DROP CONSTRAINT IF EXISTS
        fk_payment_allocation_compliance_check_v28,
    DROP CONSTRAINT IF EXISTS
        ck_payment_allocation_v28_evidence,
    DROP COLUMN IF EXISTS reservation_id,
    DROP COLUMN IF EXISTS discovery_batch_id,
    DROP COLUMN IF EXISTS wallet_compliance_check_id,
    DROP COLUMN IF EXISTS match_contract_version,
    DROP COLUMN IF EXISTS match_evidence_sha256,
    DROP COLUMN IF EXISTS confirmed_at;

REVOKE SELECT ON TABLE
    chain.chain_assets,
    chain.blockchain_transactions,
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_dual_discovery_batches,
    chain.chain_dual_discovery_event_decisions,
    chain.chain_dual_discovery_conflict_witnesses,
    wallet.wallet_compliance_checks,
    payments.invoice_status_history,
    infra.outbox_events
FROM w2cpay_state_owner;

REVOKE INSERT ON TABLE
    payments.payment_allocations
FROM w2cpay_state_owner;

REVOKE UPDATE (
    match_status
) ON TABLE chain.blockchain_transactions
FROM w2cpay_state_owner;

REVOKE UPDATE (updated_at) ON TABLE
    chain.chain_assets,
    chain.chain_provider_groups,
    chain.chain_providers,
    chain.chain_provider_endpoints,
    chain.chain_finality_policies,
    chain.chain_finality_decisions
FROM w2cpay_state_owner;

REVOKE UPDATE (recorded_at) ON TABLE
    chain.chain_dual_discovery_batches
FROM w2cpay_state_owner;

REVOKE UPDATE (created_at) ON TABLE
    wallet.wallet_compliance_checks
FROM w2cpay_state_owner;

REVOKE UPDATE (released_at) ON TABLE
    payments.invoice_amount_reservations
FROM w2cpay_state_owner;

REVOKE EXECUTE ON FUNCTION
    chain.evaluate_chain_finality_v1(uuid, bigint)
FROM w2cpay_state_owner;

GRANT EXECUTE ON FUNCTION
    chain.evaluate_chain_finality_v1(uuid, bigint)
TO w2cpay_watcher;

REVOKE USAGE ON SCHEMA chain, payments
FROM w2cpay_matcher;

RESET ROLE;

REVOKE w2cpay_watcher FROM w2cpay_matcher;

ALTER ROLE w2cpay_matcher
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_matcher RESET ALL;

COMMIT;
