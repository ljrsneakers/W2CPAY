-- Evidence-aware rollback for paid payment reconciliation.
--
-- A finding, its policy snapshot, its status history, or its outbox event is
-- a money-safety fact. V29 refuses to remove those facts or their guards.

BEGIN;

SET ROLE w2cpay_table_owner;

LOCK TABLE
    payments.invoices,
    payments.manual_review_cases,
    payments.payment_reconciliation_findings,
    payments.paid_reconciliation_scan_state,
    chain.chain_finality_decisions,
    chain.chain_finality_decision_policy_snapshots,
    payments.invoice_status_history,
    infra.outbox_events
IN ACCESS EXCLUSIVE MODE;

DO $refuse_v29_reconciliation_evidence_loss$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM payments.payment_reconciliation_findings
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_finality_decision_policy_snapshots
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM payments.invoice_status_history
        WHERE reason_code LIKE 'V29\_%' ESCAPE '\'
        LIMIT 1
    ) OR EXISTS (
        SELECT 1
        FROM infra.outbox_events
        WHERE payload ->>
              'reconciliation_contract_version' = '1'
        LIMIT 1
    ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'V29 paid reconciliation evidence exists; refusing destructive rollback';
    END IF;
END
$refuse_v29_reconciliation_evidence_loss$;

DROP TRIGGER IF EXISTS
    trg_capture_finality_policy_snapshot
ON chain.chain_finality_decisions;
DROP TRIGGER IF EXISTS
    trg_assert_finality_policy_snapshot
ON chain.chain_finality_decision_policy_snapshots;
DROP TRIGGER IF EXISTS
    trg_reject_finality_policy_snapshot_mutation
ON chain.chain_finality_decision_policy_snapshots;
DROP TRIGGER IF EXISTS
    trg_reject_finality_policy_snapshot_truncate
ON chain.chain_finality_decision_policy_snapshots;
DROP TRIGGER IF EXISTS
    ct_assert_manual_review_case_alignment
ON payments.manual_review_cases;
DROP TRIGGER IF EXISTS
    ct_assert_invoice_review_case_alignment
ON payments.invoices;
DROP TRIGGER IF EXISTS
    trg_guard_reconciled_manual_review_case
ON payments.manual_review_cases;

DROP TRIGGER IF EXISTS
    trg_assert_paid_reconciliation_finding
ON payments.payment_reconciliation_findings;
DROP TRIGGER IF EXISTS
    trg_reject_paid_reconciliation_finding_mutation
ON payments.payment_reconciliation_findings;
DROP TRIGGER IF EXISTS
    trg_reject_paid_reconciliation_finding_truncate
ON payments.payment_reconciliation_findings;
DROP TRIGGER IF EXISTS
    trg_guard_paid_reconciliation_history
ON payments.invoice_status_history;
DROP TRIGGER IF EXISTS
    trg_guard_paid_reconciliation_history_truncate
ON payments.invoice_status_history;
DROP TRIGGER IF EXISTS
    trg_guard_paid_reconciliation_outbox
ON infra.outbox_events;
DROP TRIGGER IF EXISTS
    trg_guard_paid_reconciliation_outbox_truncate
ON infra.outbox_events;
DROP TRIGGER IF EXISTS
    trg_block_paid_reconciliation_auto_recovery
ON payments.invoices;
DROP TRIGGER IF EXISTS
    ct_assert_paid_reconciliation_invoice
ON payments.invoices;

DROP TRIGGER IF EXISTS
    ct_assert_v28_invoice_funding
ON payments.invoices;

CREATE CONSTRAINT TRIGGER ct_assert_v28_invoice_funding
AFTER UPDATE ON payments.invoices
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (
    OLD.status IS DISTINCT FROM NEW.status
    OR OLD.received_payment_amount IS DISTINCT FROM
       NEW.received_payment_amount
    OR OLD.confirmed_payment_amount IS DISTINCT FROM
       NEW.confirmed_payment_amount
    OR OLD.received_amount_atomic IS DISTINCT FROM
       NEW.received_amount_atomic
    OR OLD.confirmed_amount_atomic IS DISTINCT FROM
       NEW.confirmed_amount_atomic
    OR OLD.funding_outcome IS DISTINCT FROM NEW.funding_outcome
    OR OLD.review_required IS DISTINCT FROM NEW.review_required
    OR OLD.invoice_version IS DISTINCT FROM NEW.invoice_version
    OR OLD.detected_at IS DISTINCT FROM NEW.detected_at
    OR OLD.paid_at IS DISTINCT FROM NEW.paid_at
)
EXECUTE FUNCTION payments.assert_v28_invoice_funding_v1();

GRANT CREATE ON SCHEMA chain, payments
TO w2cpay_state_owner;

RESET ROLE;
SET ROLE w2cpay_state_owner;

ALTER FUNCTION payments.record_v28_exact_transition_facts_v1(
    uuid, varchar, uuid, uuid, varchar, varchar
) RESET DateStyle;
ALTER FUNCTION payments.assert_v28_invoice_funding_v1()
    RESET DateStyle;
ALTER FUNCTION payments.compute_finalized_exact_match_evidence_v1(
    uuid, uuid, uuid, uuid, uuid, uuid
) RESET DateStyle;

DROP FUNCTION IF EXISTS
    payments.process_paid_reconciliation_v1(integer);
DROP FUNCTION IF EXISTS
    payments.assert_paid_reconciliation_invoice_v1();
DROP FUNCTION IF EXISTS
    payments.build_paid_reconciliation_outbox_v1(uuid);
DROP FUNCTION IF EXISTS
    payments.build_paid_reconciliation_history_v1(uuid);
DROP FUNCTION IF EXISTS
    payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid);
DROP FUNCTION IF EXISTS
    payments.invoice_has_current_paid_reconciliation_v1(uuid, bigint);
DROP FUNCTION IF EXISTS
    payments.block_paid_reconciliation_auto_recovery_v1();
DROP FUNCTION IF EXISTS
    payments.guard_paid_reconciliation_outbox_v1();
DROP FUNCTION IF EXISTS
    payments.guard_paid_reconciliation_history_v1();
DROP FUNCTION IF EXISTS
    payments.reject_paid_reconciliation_finding_mutation_v1();
DROP FUNCTION IF EXISTS
    payments.assert_paid_reconciliation_finding_v1();
DROP FUNCTION IF EXISTS
    payments.recompute_paid_reconciliation_evidence_v1(uuid);
DROP FUNCTION IF EXISTS
    payments.build_paid_reconciliation_evidence_v1(
        uuid, uuid, uuid, varchar, uuid, uuid, uuid, uuid,
        varchar, bigint, bigint, timestamptz, varchar,
        numeric, numeric, numeric, numeric, timestamptz, timestamptz,
        uuid, bigint, varchar, integer, timestamptz, uuid,
        timestamptz, varchar, timestamptz, timestamptz, boolean
    );
DROP FUNCTION IF EXISTS
    payments.compute_paid_reconciliation_fingerprint_v1(
        uuid, varchar, uuid, uuid, uuid, uuid
    );
DROP FUNCTION IF EXISTS
    payments.guard_reconciled_manual_review_case_v1();
DROP FUNCTION IF EXISTS
    payments.assert_manual_review_case_alignment_v1();
DROP FUNCTION IF EXISTS
    chain.reject_finality_policy_snapshot_mutation_v1();
DROP FUNCTION IF EXISTS
    chain.capture_finality_policy_snapshot_v1();
DROP FUNCTION IF EXISTS
    chain.assert_finality_policy_snapshot_v1();
DROP FUNCTION IF EXISTS
    chain.compute_finality_policy_snapshot_sha256_v1(
        uuid, uuid, uuid, integer, smallint, integer, varchar,
        timestamptz
    );

DO $restore_v28_conflict_gates$
DECLARE
    v_definition text;
    v_rewritten text;
    v_occurrences integer;
    v_target regprocedure;
    v_exact_payment_fact constant text := $exact_fact$
    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        JOIN chain.chain_dual_discovery_conflict_witnesses AS witness
          ON witness.batch_id = conflict_batch.batch_id
        WHERE conflict_batch.chain_asset_id =
              v_transaction.chain_asset_id
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND int8range(
                  conflict_batch.scan_from_block,
                  conflict_batch.scan_through_block,
                  '[]'
              ) @> v_transaction.block_number
          AND chain.conflict_witness_impacts_transaction_v1(
            witness.id,
            v_transaction.id
        )
    ) THEN
$exact_fact$;
    v_v28_payment_fact constant text := $v28_fact$
    IF EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_batches AS conflict_batch
        WHERE conflict_batch.chain_asset_id =
              v_transaction.chain_asset_id
          AND conflict_batch.outcome_status = 'RECORDED_CONFLICT'
          AND conflict_batch.scan_from_block <=
              v_transaction.block_number
          AND conflict_batch.scan_through_block >=
              v_transaction.block_number
    ) OR EXISTS (
        SELECT 1
        FROM chain.chain_dual_discovery_conflict_witnesses AS witness
        JOIN chain.chain_dual_discovery_batches AS witness_batch
          ON witness_batch.batch_id = witness.batch_id
         AND witness_batch.chain_asset_id =
             v_transaction.chain_asset_id
        WHERE (
                witness.txid = v_transaction.txid
                AND witness.event_index = v_transaction.event_index
              )
           OR witness.block_number = v_transaction.block_number
    ) THEN
$v28_fact$;
    v_exact_candidate constant text := $exact_candidate$
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_batches
                   AS conflict_batch
              JOIN chain.chain_dual_discovery_conflict_witnesses
                   AS witness
                ON witness.batch_id = conflict_batch.batch_id
              WHERE conflict_batch.chain_asset_id =
                    transaction_state.chain_asset_id
                AND conflict_batch.outcome_status =
                    'RECORDED_CONFLICT'
                AND int8range(
                        conflict_batch.scan_from_block,
                        conflict_batch.scan_through_block,
                        '[]'
                    ) @> transaction_state.block_number
                AND chain.conflict_witness_impacts_transaction_v1(
                  witness.id,
                  transaction_state.id
              )
          )
$exact_candidate$;
    v_v28_candidate constant text := $v28_candidate$
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_batches
                   AS conflict_batch
              WHERE conflict_batch.chain_asset_id =
                    transaction_state.chain_asset_id
                AND conflict_batch.outcome_status =
                    'RECORDED_CONFLICT'
                AND conflict_batch.scan_from_block <=
                    transaction_state.block_number
                AND conflict_batch.scan_through_block >=
                    transaction_state.block_number
          )
          AND NOT EXISTS (
              SELECT 1
              FROM chain.chain_dual_discovery_conflict_witnesses
                   AS witness
              JOIN chain.chain_dual_discovery_batches AS witness_batch
                ON witness_batch.batch_id = witness.batch_id
               AND witness_batch.chain_asset_id =
                   transaction_state.chain_asset_id
              WHERE (
                      witness.txid = transaction_state.txid
                      AND witness.event_index =
                          transaction_state.event_index
                    )
                 OR witness.block_number =
                    transaction_state.block_number
          )
$v28_candidate$;
BEGIN
    v_target :=
        'chain.payment_fact_has_conflict_v1(uuid,uuid,uuid)'::regprocedure;
    v_definition := pg_catalog.pg_get_functiondef(v_target);
    v_occurrences := (
        pg_catalog.length(v_definition) -
        pg_catalog.length(
            pg_catalog.replace(v_definition, v_exact_payment_fact, '')
        )
    ) / pg_catalog.length(v_exact_payment_fact);
    IF v_occurrences <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '55000',
            MESSAGE =
                'unexpected V29 payment conflict helper body; refusing V28 restore';
    END IF;
    v_rewritten := pg_catalog.replace(
        v_definition,
        v_exact_payment_fact,
        v_v28_payment_fact
    );
    EXECUTE v_rewritten;

    FOREACH v_target IN ARRAY ARRAY[
        'payments.process_finalized_tron_exact_matches_v1(integer)'::regprocedure,
        'chain.process_pending_finality_for_matcher_v1(integer)'::regprocedure
    ]
    LOOP
        v_definition := pg_catalog.pg_get_functiondef(v_target);
        v_occurrences := (
            pg_catalog.length(v_definition) -
            pg_catalog.length(
                pg_catalog.replace(v_definition, v_exact_candidate, '')
            )
        ) / pg_catalog.length(v_exact_candidate);
        IF v_occurrences <> 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE =
                    'unexpected V29 Matcher candidate body; refusing V28 restore';
        END IF;
        v_rewritten := pg_catalog.replace(
            v_definition,
            v_exact_candidate,
            v_v28_candidate
        );
        EXECUTE v_rewritten;
    END LOOP;
END
$restore_v28_conflict_gates$;

DROP FUNCTION IF EXISTS
    chain.conflict_witness_impacts_transaction_v1(uuid, uuid);

RESET ROLE;
SET ROLE w2cpay_table_owner;

REVOKE CREATE ON SCHEMA chain, payments
FROM w2cpay_state_owner;

REVOKE SELECT ON TABLE
    chain.chain_dual_discovery_block_observations
FROM w2cpay_state_owner;

DROP INDEX IF EXISTS
    chain.ix_payment_reconciliation_shared_event;
DROP INDEX IF EXISTS
    chain.ix_payment_reconciliation_conflict_block_range;
DROP INDEX IF EXISTS
    chain.ix_payment_reconciliation_conflict_batch;
DROP INDEX IF EXISTS
    chain.ix_payment_reconciliation_attestation;
DROP INDEX IF EXISTS
    payments.ix_paid_reconciliation_candidates;

DROP TABLE payments.payment_reconciliation_findings;
DROP TABLE payments.paid_reconciliation_scan_state;
DROP TABLE chain.chain_finality_decision_policy_snapshots;

REVOKE INSERT ON TABLE
    payments.manual_review_cases
FROM w2cpay_state_owner;

REVOKE UPDATE (
    state,
    available_at,
    locked_by,
    locked_until,
    last_error_code
) ON TABLE infra.outbox_events
FROM w2cpay_state_owner;

REVOKE USAGE ON SCHEMA payments
FROM w2cpay_reconciler;

RESET ROLE;

ALTER ROLE w2cpay_reconciler
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL
    VALID UNTIL 'infinity';
ALTER ROLE w2cpay_reconciler RESET ALL;

COMMIT;
