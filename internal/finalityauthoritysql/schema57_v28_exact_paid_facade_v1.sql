-- Schema57 source unit: sole two-text exact-paid runtime facade.
-- Installed owner-only first. The drained cutover grants the reviewed runtime
-- EXECUTE only after legacy writers are unusable and all assertions pass.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(
  claimed_business_root text,
  claimed_effect_id text
)
RETURNS TABLE(
  status text,
  receipt_raw bytea,
  commit_required boolean
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  replay record;
  locator record;
  protected_authority record;
  money record;
  receipt_projection record;
  ack_projection record;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_runtime_v1(claimed_business_root);

  SELECT * INTO replay
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._load_v28_exact_paid_replay_v1(
      claimed_business_root,
      claimed_effect_id
    );
  IF replay.status IS NOT NULL THEN
    RETURN QUERY SELECT replay.status, replay.receipt_raw, false;
    RETURN;
  END IF;

  -- Protected authority precedes every money lock. The locator parses only
  -- owner-locked bytes; callers cannot supply Invoice identity or version.
  SELECT * INTO STRICT protected_authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_authority_v1(claimed_effect_id);

  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_authority_locator_v1(claimed_effect_id);

  IF locator.business_root_id <> claimed_business_root
    OR locator.effect_id <> claimed_effect_id
    OR locator.effect_id <> protected_authority.effect_id
    OR locator.intent_id <> protected_authority.intent_id
    OR locator.durable_intent_sha256 <> protected_authority.durable_intent_sha256
    OR locator.mutation_request_sha256 <> protected_authority.mutation_request_sha256
    OR locator.protected_envelope_sha256 <>
      protected_authority.protected_envelope_sha256
  THEN
    RAISE EXCEPTION 'V28 exact-paid claimed authority mismatch'
      USING ERRCODE = 'P2301';
  END IF;

  SELECT * INTO STRICT money
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(
      locator.invoice_id,
      locator.expected_invoice_version,
      claimed_effect_id
    );

  SELECT * INTO STRICT receipt_projection
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_receipt_v1(
      claimed_business_root,
      pg_catalog.decode(claimed_effect_id, 'hex'),
      locator.intent_id,
      pg_catalog.decode(locator.durable_intent_sha256, 'hex'),
      pg_catalog.decode(locator.mutation_request_sha256, 'hex'),
      pg_catalog.decode(locator.protected_effect_payload_sha256, 'hex'),
      pg_catalog.decode(protected_authority.record_sha256, 'hex'),
      pg_catalog.decode(protected_authority.stored_consumption_outcome_sha256, 'hex'),
      pg_catalog.decode(protected_authority.consumed_fence_sha256, 'hex'),
      money.invoice_id, money.invoice_no,
      money.invoice_before_sha256, money.invoice_paid_sha256,
      money.previous_invoice_version,
      money.allocation_id, money.allocation_sha256,
      money.blockchain_transaction_id, money.match_evidence_sha256,
      money.detected_history_id, money.detected_history_sha256,
      money.confirming_history_id, money.confirming_history_sha256,
      money.paid_history_id, money.paid_history_sha256,
      money.detected_outbox_id, money.detected_outbox_event_id,
      money.detected_outbox_sha256,
      money.confirming_outbox_id, money.confirming_outbox_event_id,
      money.confirming_outbox_sha256,
      money.paid_outbox_id, money.paid_outbox_event_id,
      money.paid_outbox_sha256, money.paid_payload_sha256,
      money.fulfillment_hold_id, money.fulfillment_ack_id,
      money.fulfillment_hold_sha256,
      protected_authority.protected_consumer_outbox_id,
      pg_catalog.decode(locator.protected_envelope_sha256, 'hex'),
      money.owner_time
    );

  -- 6. Permanent workflow receipt.
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts(
      effect_id, business_root_id, intent_id, durable_intent_sha256,
      mutation_request_sha256, payload_sha256, record_sha256,
      stored_consumption_outcome_sha256, consumed_fence_sha256,
      target_aggregate_id, previous_aggregate_version,
      previous_aggregate_state_sha256, applied_aggregate_version,
      applied_aggregate_state_sha256, applied_at, receipt_raw, receipt_sha256
    ) VALUES (
      claimed_effect_id, claimed_business_root, locator.intent_id,
      locator.durable_intent_sha256, locator.mutation_request_sha256,
      locator.protected_effect_payload_sha256,
      protected_authority.record_sha256,
      protected_authority.stored_consumption_outcome_sha256,
      protected_authority.consumed_fence_sha256,
      protected_authority.effect_payload_target_aggregate_id,
      protected_authority.effect_payload_expected_aggregate_version,
      protected_authority.effect_payload_expected_aggregate_state_sha256,
      protected_authority.effect_payload_next_aggregate_version,
      protected_authority.effect_payload_next_aggregate_state_sha256,
      money.owner_time, receipt_projection.receipt_raw,
      pg_catalog.encode(receipt_projection.receipt_sha256, 'hex')
    );

  SELECT * INTO STRICT ack_projection
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_consumer_ack_v1(
      protected_authority.protected_consumer_outbox_id,
      pg_catalog.decode(claimed_effect_id, 'hex'),
      receipt_projection.receipt_raw,
      money.owner_time
    );

  -- 7. Protected consumer Outbox ACK.
  INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks(outbox_id,effect_id,receipt_sha256,acknowledged_at)
  VALUES (
    ack_projection.outbox_id,
    ack_projection.effect_id,
    ack_projection.receipt_sha256,
    ack_projection.acknowledged_at
  );

  -- 8. Force every deferred business assertion before a commit-capable result.
  SET CONSTRAINTS ALL IMMEDIATE;

  SELECT * INTO STRICT replay
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._load_v28_exact_paid_replay_v1(
      claimed_business_root,
      claimed_effect_id
    );
  IF replay.status <> 'APPLIED_EXACT'
    OR replay.commit_required
    OR replay.receipt_raw IS DISTINCT FROM receipt_projection.receipt_raw
  THEN
    RAISE EXCEPTION 'V28 exact-paid permanent bundle reload failed'
      USING ERRCODE = 'P2302';
  END IF;

  RETURN QUERY SELECT 'APPLIED_EXACT'::text, replay.receipt_raw, true;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .apply_or_resolve_v28_exact_paid_v1(text,text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

-- Deliberately no runtime grant in this owner-only source unit.
