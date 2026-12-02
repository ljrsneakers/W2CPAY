-- Schema57 source unit: atomic old-writer cutover and exact runtime grants.
-- The enclosing migration must prove stopped-safe external authority, exact
-- role identities, bindings, and a zero-runtime-EXECUTE pre-state first.

RESET ROLE;
SET LOCAL search_path = pg_catalog;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
LOCK TABLE
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
IN SHARE ROW EXCLUSIVE MODE;
RESET ROLE;

SET LOCAL ROLE w2cpay_state_owner;
REVOKE EXECUTE ON FUNCTION
  payments.process_finalized_tron_exact_matches_v1(integer)
FROM PUBLIC, w2cpay_matcher;
RESET ROLE;

SET LOCAL ROLE w2cpay_table_owner;
LOCK TABLE
  payments.invoices,
  payments.payment_allocations,
  payments.invoice_status_history,
  infra.outbox_events,
  fulfillment.holds
IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE payments.invoices
  DISABLE TRIGGER trg_invoice_create_fulfillment_hold;
DROP TRIGGER ct_assert_v28_payment_allocation
  ON payments.payment_allocations;
CREATE CONSTRAINT TRIGGER ct_assert_v28_payment_allocation
AFTER INSERT OR UPDATE OR DELETE
ON payments.payment_allocations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1();
RESET ROLE;

-- No runtime grant occurs before both legacy mutation paths are unusable.
SET LOCAL ROLE w2cpay_fa_admission_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_admission_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(
    text,text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(
    text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,
    bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(
    text,text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(
    text,text,text,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(
    text,text,uuid,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(
    text,text,text,uuid,bigint,text,integer
  ),
  w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(
    text
  )
TO w2cpay_fa_admission_login;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_fence_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
TO w2cpay_fa_fence_consumption_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(
    text
  )
TO w2cpay_fa_fence_consumption_login;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_fa_exact_paid_workflow_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .apply_or_resolve_v28_exact_paid_v1(text,text),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .runtime_health_v1(text)
TO w2cpay_fa_exact_paid_workflow_login;
RESET ROLE;

-- PUBLIC CONNECT was revoked by the pre-cutover identity provisioner. Make
-- the three pools reachable only after every exact function grant and both
-- legacy mutation paths have been cut off in this transaction.
DO $grant_exact_runtime_connect$
BEGIN
  EXECUTE pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO ' ||
    'w2cpay_fa_admission_login, ' ||
    'w2cpay_fa_fence_consumption_login, ' ||
    'w2cpay_fa_exact_paid_workflow_login',
    pg_catalog.current_database()
  );
END
$grant_exact_runtime_connect$;
