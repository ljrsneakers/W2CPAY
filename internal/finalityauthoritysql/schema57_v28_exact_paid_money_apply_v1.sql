-- Schema57 source unit: sole owner-to-owner Schema54 exact-paid business writer.
--
-- The public two-text facade is owned by the isolated Workflow owner.  This
-- internal function is owned by the existing NOLOGIN state owner so the
-- released invoice protected-column trigger continues to enforce its original
-- current_user boundary.  Only the Workflow owner may execute this function;
-- no LOGIN role receives this capability.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

-- The state owner may use only these reviewed owner-side codecs/authorities.
-- This is not a runtime grant.
SET LOCAL ROLE w2cpay_fa_workflow_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(uuid,bigint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(uuid,bigint,text),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._generate_v28_exact_paid_owner_identities_v1(text,timestamp with time zone,uuid[]),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_allocation_v1(uuid,uuid,uuid,bytea,integer,text,text,uuid,uuid,uuid,uuid,bytea,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_transaction_state_v1(uuid,uuid,bytea,integer,text,text,text,text,text,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(uuid,text,uuid,integer,uuid,text,uuid,uuid,uuid,uuid,text,text,text,smallint,text,text,text,text,text,text,text,text,text,bytea,uuid,text,text,timestamp with time zone,text,text,boolean,bigint,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(uuid,uuid,uuid,uuid,text,bigint,uuid,uuid,uuid,uuid,uuid,text,bytea,integer,bigint,timestamp with time zone,timestamp with time zone,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(uuid,uuid,uuid,text,text,text,uuid,text,text,text,bigint,text,text,text,text,bytea,text,bytea,integer,bigint,timestamp with time zone,timestamp with time zone),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_hold_creation_v1(uuid,text,uuid,uuid,uuid,bigint,timestamp with time zone)
TO w2cpay_state_owner;

RESET ROLE;
SET LOCAL ROLE w2cpay_state_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._apply_v28_exact_paid_money_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
)
RETURNS TABLE(
  owner_time timestamp with time zone,
  invoice_id uuid,
  invoice_no text,
  invoice_before_sha256 bytea,
  invoice_paid_sha256 bytea,
  previous_invoice_version bigint,
  allocation_id uuid,
  allocation_sha256 bytea,
  blockchain_transaction_id uuid,
  match_evidence_sha256 bytea,
  detected_history_id uuid,
  detected_history_sha256 bytea,
  confirming_history_id uuid,
  confirming_history_sha256 bytea,
  paid_history_id uuid,
  paid_history_sha256 bytea,
  detected_outbox_id uuid,
  detected_outbox_event_id text,
  detected_outbox_sha256 bytea,
  confirming_outbox_id uuid,
  confirming_outbox_event_id text,
  confirming_outbox_sha256 bytea,
  paid_outbox_id uuid,
  paid_outbox_event_id text,
  paid_outbox_sha256 bytea,
  paid_payload_sha256 bytea,
  fulfillment_hold_id uuid,
  fulfillment_ack_id text,
  fulfillment_hold_sha256 bytea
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
  bridge record;
  authority record;
  identities record;
  invoice_before payments.invoices%ROWTYPE;
  invoice_after payments.invoices%ROWTYPE;
  intent_row payments.payment_intents%ROWTYPE;
  transaction_row chain.blockchain_transactions%ROWTYPE;
  hold_row fulfillment.holds%ROWTYPE;
  allocation_digest bytea;
  invoice_before_digest bytea;
  invoice_paid_digest bytea;
  detected_history_digest bytea;
  confirming_history_digest bytea;
  paid_history_digest bytea;
  detected_outbox_digest bytea;
  confirming_outbox_digest bytea;
  paid_outbox_digest bytea;
  paid_payload_digest bytea;
  hold_digest bytea;
  hold_deadline timestamp with time zone;
  payment_amount numeric(38,18);
  delayed_detection boolean;
  history_snapshot jsonb;
  outbox_payload jsonb;
  actual_pending_count integer;
  affected integer;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR current_user <> 'w2cpay_state_owner'
    OR p_expected_invoice_version < 1
    OR p_effect_id !~ '^[0-9a-f]{64}$'
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid money writer invocation'
      USING ERRCODE = '25001';
  END IF;

  -- The legacy PAID trigger owns a different UUID, ACK and clock.  An enabled
  -- copy would create a dual writer and is therefore a hard cutover failure.
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger AS trigger_state
    WHERE trigger_state.tgrelid = 'payments.invoices'::pg_catalog.regclass
      AND trigger_state.tgname = 'trg_invoice_create_fulfillment_hold'
      AND NOT trigger_state.tgisinternal
      AND trigger_state.tgenabled <> 'D'
  ) THEN
    RAISE EXCEPTION 'legacy M34 paid-hold mutator remains enabled'
      USING ERRCODE = '55000';
  END IF;

  -- Cursor-before-money compatibility projection. It either reuses exact
  -- retained evidence or inserts its deterministic Schema54 projection.
  SELECT * INTO STRICT bridge
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._ensure_v28_exact_paid_v3_legacy_projection_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  IF bridge.projection_status NOT IN ('NOT_REQUIRED', 'EXISTING', 'PROJECTED')
    OR (
      bridge.projection_status IN ('EXISTING', 'PROJECTED')
      AND bridge.discovery_batch_id IS NULL
    )
  THEN
    RAISE EXCEPTION 'V28 exact-paid legacy discovery projection unavailable'
      USING ERRCODE = '55000';
  END IF;

  -- This call owns the sole post-lock clock and revalidates all mutable and
  -- immutable authority families after the complete global lock order.
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._decide_v28_exact_paid_post_lock_v1(
      p_invoice_id,
      p_expected_invoice_version,
      p_effect_id
    );

  IF authority.decision <> 'ELIGIBLE'
    OR authority.owner_time IS NULL
    OR authority.invoice_id <> p_invoice_id
    OR authority.invoice_version <> p_expected_invoice_version
    OR (
      bridge.discovery_batch_id IS NOT NULL
      AND authority.discovery_batch_id <> bridge.discovery_batch_id
    )
    OR authority.workflow_receipt_count <> 0
    OR authority.consumer_ack_count <> 0
    OR authority.quorum_evidence_count <> 2
    OR authority.contradictory_attestation_count <> 0
    OR authority.manifest_revocation_count <> 0
    OR authority.activation_revocation_count <> 0
    OR authority.competing_activation_count <> 0
    OR authority.same_pair_revocation_count <> 0
  THEN
    RAISE EXCEPTION 'V28 exact-paid authority is not eligible'
      USING ERRCODE = '55000';
  END IF;

  SELECT * INTO STRICT identities
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._generate_v28_exact_paid_owner_identities_v1(
      authority.decision,
      authority.owner_time,
      ARRAY[
        authority.invoice_id,
        authority.blockchain_transaction_id,
        authority.finality_decision_id,
        authority.wallet_id,
        authority.wallet_compliance_check_id,
        authority.store_id,
        authority.merchant_id,
        authority.payment_intent_id
      ]
    );

  -- Fresh locked-row reload. Every value below is owner-derived.
  SELECT * INTO STRICT invoice_before
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = authority.invoice_id
    AND invoice_state.invoice_version = authority.invoice_version
  FOR UPDATE OF invoice_state;

  SELECT * INTO STRICT intent_row
  FROM payments.payment_intents AS intent_state
  WHERE intent_state.id = authority.payment_intent_id
    AND intent_state.current_invoice_id = authority.invoice_id
  FOR SHARE OF intent_state;

  SELECT * INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = authority.blockchain_transaction_id
  FOR UPDATE OF transaction_state;

  IF invoice_before.status NOT IN ('PENDING', 'EXPIRED')
    OR invoice_before.funding_outcome <> 'NONE'
    OR invoice_before.review_required
    OR invoice_before.received_payment_amount <> 0
    OR invoice_before.confirmed_payment_amount <> 0
    OR invoice_before.received_amount_atomic <> 0
    OR invoice_before.confirmed_amount_atomic <> 0
    OR invoice_before.detected_at IS NOT NULL
    OR invoice_before.paid_at IS NOT NULL
    OR invoice_before.expected_amount_atomic <> authority.expected_amount_atomic
    OR transaction_row.amount_atomic <> authority.expected_amount_atomic
    OR transaction_row.match_status <> 'UNMATCHED'
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.finality_decision_id <> authority.finality_decision_id
  THEN
    RAISE EXCEPTION 'V28 exact-paid money rows changed after authority lock'
      USING ERRCODE = '40001';
  END IF;

  payment_amount := transaction_row.amount_atomic /
    pg_catalog.power(10::numeric, invoice_before.asset_decimals);
  delayed_detection := invoice_before.status = 'EXPIRED'
    OR transaction_row.first_seen_at > invoice_before.expires_at;

  SELECT projection.digest INTO STRICT allocation_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_allocation_v1(
      identities.allocation_id,
      invoice_before.id,
      transaction_row.id,
      pg_catalog.decode(transaction_row.txid, 'hex'),
      transaction_row.event_index,
      transaction_row.amount_atomic::text,
      transaction_row.amount_atomic::text,
      authority.reservation_id,
      authority.discovery_batch_id,
      authority.finality_decision_id,
      authority.wallet_compliance_check_id,
      authority.match_evidence_sha256,
      authority.owner_time
    ) AS projection;

  PERFORM 1
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_transaction_state_v1(
      transaction_row.id,
      identities.allocation_id,
      pg_catalog.decode(transaction_row.txid, 'hex'),
      transaction_row.event_index,
      transaction_row.amount_atomic::text,
      transaction_row.transaction_status,
      transaction_row.confirmation_status,
      transaction_row.finality_status,
      transaction_row.match_status,
      authority.owner_time
    );

  SELECT projection.digest INTO STRICT invoice_before_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(
      invoice_before.id, invoice_before.invoice_no, invoice_before.payment_intent_id,
      invoice_before.attempt_no, invoice_before.supersedes_invoice_id,
      invoice_before.reissue_reason, invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.wallet_id, invoice_before.chain_asset_id, invoice_before.network,
      invoice_before.asset, invoice_before.token_contract, invoice_before.asset_decimals,
      invoice_before.base_payment_amount::text,
      invoice_before.expected_payment_amount::text,
      invoice_before.received_payment_amount::text,
      invoice_before.confirmed_payment_amount::text,
      invoice_before.base_amount_atomic::text, invoice_before.expected_amount_atomic::text,
      invoice_before.received_amount_atomic::text,
      invoice_before.confirmed_amount_atomic::text,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.exchange_rate_quote_id, invoice_before.exchange_rate::text,
      invoice_before.rate_source, invoice_before.quote_valid_until_at_creation,
      invoice_before.status, invoice_before.funding_outcome, invoice_before.review_required,
      invoice_before.invoice_version, invoice_before.created_at, invoice_before.detected_at,
      invoice_before.paid_at, invoice_before.expires_at, invoice_before.expired_at,
      invoice_before.cancelled_at, invoice_before.matching_until, invoice_before.reuse_after,
      invoice_before.updated_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.digest INTO STRICT invoice_paid_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_invoice_pair_v1(
      invoice_before.id, invoice_before.invoice_no, invoice_before.payment_intent_id,
      invoice_before.attempt_no, invoice_before.supersedes_invoice_id,
      invoice_before.reissue_reason, invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.wallet_id, invoice_before.chain_asset_id, invoice_before.network,
      invoice_before.asset, invoice_before.token_contract, invoice_before.asset_decimals,
      invoice_before.base_payment_amount::text,
      invoice_before.expected_payment_amount::text,
      invoice_before.received_payment_amount::text,
      invoice_before.confirmed_payment_amount::text,
      invoice_before.base_amount_atomic::text, invoice_before.expected_amount_atomic::text,
      invoice_before.received_amount_atomic::text,
      invoice_before.confirmed_amount_atomic::text,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.exchange_rate_quote_id, invoice_before.exchange_rate::text,
      invoice_before.rate_source, invoice_before.quote_valid_until_at_creation,
      invoice_before.status, invoice_before.funding_outcome, invoice_before.review_required,
      invoice_before.invoice_version, invoice_before.created_at, invoice_before.detected_at,
      invoice_before.paid_at, invoice_before.expires_at, invoice_before.expired_at,
      invoice_before.cancelled_at, invoice_before.matching_until, invoice_before.reuse_after,
      invoice_before.updated_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.digest INTO STRICT detected_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.digest INTO STRICT confirming_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.digest INTO STRICT paid_history_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_history_set_v1(
      identities.detected_history_id, identities.confirming_history_id,
      identities.paid_history_id, invoice_before.id, invoice_before.status,
      invoice_before.invoice_version, identities.allocation_id, transaction_row.id,
      authority.finality_decision_id, authority.discovery_batch_id,
      authority.wallet_compliance_check_id, transaction_row.amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp,
      transaction_row.first_seen_at, invoice_before.expires_at, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 3;

  SELECT projection.row_digest INTO STRICT detected_outbox_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 1;

  SELECT projection.row_digest INTO STRICT confirming_outbox_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 2;

  SELECT projection.row_digest, projection.payload_digest
  INTO STRICT paid_outbox_digest, paid_payload_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_outbox_set_v1(
      identities.detected_outbox_id, identities.confirming_outbox_id,
      identities.paid_outbox_id, identities.detected_event_id,
      identities.confirming_event_id, identities.paid_event_id,
      invoice_before.id, intent_row.payment_id, invoice_before.invoice_no,
      intent_row.external_order_id, invoice_before.invoice_version,
      invoice_before.network, invoice_before.asset, invoice_before.token_contract,
      invoice_before.payment_address, invoice_before.payment_address_canonical,
      invoice_before.expected_amount_atomic::text,
      pg_catalog.decode(transaction_row.txid, 'hex'), transaction_row.event_index,
      transaction_row.block_number, transaction_row.block_timestamp, authority.owner_time
    ) AS projection
  WHERE projection.stage_sequence = 3;

  SELECT projection.ack_deadline, projection.digest
  INTO STRICT hold_deadline, hold_digest
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._v28_exact_paid_hold_creation_v1(
      identities.hold_id, identities.fulfillment_ack_id, invoice_before.id,
      invoice_before.merchant_id, invoice_before.store_id,
      invoice_before.invoice_version + 3, authority.owner_time
    ) AS projection;

  -- 1. Allocation and transaction state.
  INSERT INTO payments.payment_allocations(
    id, invoice_id, blockchain_transaction_id, allocated_amount_atomic,
    match_method, status, finality_decision_id, reservation_id,
    discovery_batch_id, wallet_compliance_check_id, match_contract_version,
    match_evidence_sha256, confirmed_at, created_at, updated_at
  ) VALUES (
    identities.allocation_id, invoice_before.id, transaction_row.id,
    transaction_row.amount_atomic, 'EXACT_AMOUNT', 'CONFIRMED',
    authority.finality_decision_id, authority.reservation_id,
    authority.discovery_batch_id, authority.wallet_compliance_check_id, 1,
    authority.match_evidence_sha256, authority.owner_time,
    authority.owner_time, authority.owner_time
  );

  UPDATE chain.blockchain_transactions AS transaction_state
  SET match_status = 'ALLOCATED'
  WHERE transaction_state.id = transaction_row.id
    AND transaction_state.match_status = 'UNMATCHED';
  GET DIAGNOSTICS affected = ROW_COUNT;
  IF affected <> 1 THEN
    RAISE EXCEPTION 'V28 exact-paid transaction allocation race'
      USING ERRCODE = '40001';
  END IF;

  history_snapshot := pg_catalog.jsonb_build_object(
    'match_contract_version', 1,
    'allocation_id', identities.allocation_id::text,
    'blockchain_transaction_id', transaction_row.id::text,
    'finality_decision_id', authority.finality_decision_id::text,
    'discovery_batch_id', authority.discovery_batch_id::text,
    'wallet_compliance_check_id', authority.wallet_compliance_check_id::text,
    'amount_atomic', transaction_row.amount_atomic::text,
    'txid', transaction_row.txid,
    'event_index', transaction_row.event_index,
    'block_number', transaction_row.block_number::text,
    'block_timestamp', transaction_row.block_timestamp::text,
    'delayed_detection', delayed_detection
  );

  -- 2. DETECTED, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'DETECTED',
      received_payment_amount = payment_amount,
      confirmed_payment_amount = payment_amount,
      received_amount_atomic = transaction_row.amount_atomic,
      confirmed_amount_atomic = transaction_row.amount_atomic,
      funding_outcome = 'EXACT',
      review_required = false,
      detected_at = authority.owner_time,
      invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version
    AND invoice_state.status = invoice_before.status
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.detected_history_id, invoice_before.id, invoice_before.status,
    'DETECTED', invoice_before.invoice_version + 1, 'CHAIN_EVENT',
    transaction_row.id, 'SYSTEM', NULL, 'V28_FINALIZED_EXACT_DETECTED',
    NULL, history_snapshot, authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_build_object(
    'match_contract_version', 1, 'payment_id', intent_row.payment_id,
    'invoice_no', invoice_before.invoice_no, 'order_id', intent_row.external_order_id,
    'status', 'DETECTED', 'funding_outcome', 'EXACT',
    'invoice_version', invoice_before.invoice_version + 1,
    'network', invoice_before.network, 'asset', invoice_before.asset,
    'token_contract', invoice_before.token_contract, 'address', invoice_before.payment_address,
    'expected_amount_atomic', invoice_before.expected_amount_atomic::text,
    'received_amount_atomic', transaction_row.amount_atomic::text,
    'txid', transaction_row.txid, 'event_index', transaction_row.event_index,
    'block_number', transaction_row.block_number::text,
    'block_timestamp', transaction_row.block_timestamp::text, 'paid_at', NULL
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.detected_outbox_id, identities.detected_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 1, 'payment.detected',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  -- The legacy V28 writer advanced one status per transaction. Validate the
  -- same deferred Invoice funding contract after each complete stage before
  -- the next in-transaction status replaces the visible Invoice row.
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  -- 3. CONFIRMING, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'CONFIRMING', invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version + 1
    AND invoice_state.status = 'DETECTED'
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.confirming_history_id, invoice_before.id, 'DETECTED',
    'CONFIRMING', invoice_before.invoice_version + 2, 'CHAIN_EVENT',
    transaction_row.id, 'SYSTEM', NULL, 'V28_FINALIZED_EXACT_CONFIRMING',
    NULL, history_snapshot, authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_set(
    pg_catalog.jsonb_set(outbox_payload, '{status}', '"CONFIRMING"'::jsonb),
    '{invoice_version}', pg_catalog.to_jsonb(invoice_before.invoice_version + 2)
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.confirming_outbox_id, identities.confirming_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 2, 'payment.confirming',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  -- 4. PAID, History and Outbox.
  UPDATE payments.invoices AS invoice_state
  SET status = 'PAID', paid_at = authority.owner_time,
      invoice_version = invoice_state.invoice_version + 1,
      updated_at = authority.owner_time
  WHERE invoice_state.id = invoice_before.id
    AND invoice_state.invoice_version = invoice_before.invoice_version + 2
    AND invoice_state.status = 'CONFIRMING'
  RETURNING invoice_state.* INTO STRICT invoice_after;

  INSERT INTO payments.invoice_status_history(
    id, invoice_id, from_status, to_status, invoice_version, cause_type,
    cause_id, actor_type, actor_user_id, reason_code, reason, snapshot, created_at
  ) VALUES (
    identities.paid_history_id, invoice_before.id, 'CONFIRMING', 'PAID',
    invoice_before.invoice_version + 3, 'CHAIN_EVENT', transaction_row.id,
    'SYSTEM', NULL, 'V28_FINALIZED_EXACT_PAID', NULL, history_snapshot,
    authority.owner_time
  );

  outbox_payload := pg_catalog.jsonb_set(
    pg_catalog.jsonb_set(outbox_payload, '{status}', '"PAID"'::jsonb),
    '{invoice_version}', pg_catalog.to_jsonb(invoice_before.invoice_version + 3)
  );
  outbox_payload := pg_catalog.jsonb_set(
    outbox_payload, '{paid_at}', pg_catalog.to_jsonb(authority.owner_time::text)
  );
  INSERT INTO infra.outbox_events(
    id, event_id, aggregate_type, aggregate_id, aggregate_version, event_type,
    payload, state, attempt_count, available_at, created_at
  ) VALUES (
    identities.paid_outbox_id, identities.paid_event_id, 'INVOICE',
    invoice_before.id, invoice_before.invoice_version + 3, 'payment.paid',
    outbox_payload, 'PENDING', 0, authority.owner_time, authority.owner_time
  );

  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding IMMEDIATE;
  SET CONSTRAINTS payments.ct_assert_v28_invoice_funding DEFERRED;

  SELECT pg_catalog.count(*)::integer INTO actual_pending_count
  FROM payments.invoices AS open_invoice
  WHERE open_invoice.wallet_id = invoice_before.wallet_id
    AND open_invoice.status IN ('PENDING','DETECTED','PARTIAL','CONFIRMING','OVERPAID');

  UPDATE wallet.wallets AS wallet_state
  SET current_pending_count = actual_pending_count,
      version = wallet_state.version + 1,
      updated_at = authority.owner_time
  WHERE wallet_state.id = invoice_before.wallet_id;

  -- 5. Explicit pristine Hold. No default UUID/time and no conflict fallback.
  INSERT INTO fulfillment.holds(
    id, ack_id, invoice_id, merchant_id, store_id, webhook_event_id,
    webhook_delivery_id, event_id, delivery_id, invoice_version, state,
    ack_deadline, acknowledged_at, manual_review_at,
    acknowledged_by_api_key_id, processing_result, merchant_order_status,
    idempotency_key_hash, request_fingerprint, version, created_at, updated_at
  ) VALUES (
    identities.hold_id, identities.fulfillment_ack_id, invoice_before.id,
    invoice_before.merchant_id, invoice_before.store_id, NULL, NULL, NULL, NULL,
    invoice_before.invoice_version + 3, 'HOLD_PENDING', hold_deadline,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1,
    authority.owner_time, authority.owner_time
  );

  SELECT * INTO STRICT hold_row
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.id = identities.hold_id
    AND hold_state.invoice_id = invoice_before.id
  FOR SHARE OF hold_state;

  IF invoice_after.status <> 'PAID'
    OR invoice_after.invoice_version <> invoice_before.invoice_version + 3
    OR invoice_after.paid_at <> authority.owner_time
    OR invoice_after.detected_at <> authority.owner_time
    OR hold_row.ack_id <> identities.fulfillment_ack_id
    OR hold_row.invoice_version <> invoice_after.invoice_version
    OR hold_row.state <> 'HOLD_PENDING'
    OR hold_row.ack_deadline <> hold_deadline
    OR hold_row.created_at <> authority.owner_time
    OR hold_row.updated_at <> authority.owner_time
  THEN
    RAISE EXCEPTION 'V28 exact-paid business bundle reload failed'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.owner_time,
    invoice_before.id,
    invoice_before.invoice_no::text,
    invoice_before_digest,
    invoice_paid_digest,
    invoice_before.invoice_version,
    identities.allocation_id,
    allocation_digest,
    transaction_row.id,
    authority.match_evidence_sha256,
    identities.detected_history_id,
    detected_history_digest,
    identities.confirming_history_id,
    confirming_history_digest,
    identities.paid_history_id,
    paid_history_digest,
    identities.detected_outbox_id,
    identities.detected_event_id,
    detected_outbox_digest,
    identities.confirming_outbox_id,
    identities.confirming_event_id,
    confirming_outbox_digest,
    identities.paid_outbox_id,
    identities.paid_event_id,
    paid_outbox_digest,
    paid_payload_digest,
    identities.hold_id,
    identities.fulfillment_ack_id,
    hold_digest;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(uuid,bigint,text)
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._apply_v28_exact_paid_money_v1(uuid,bigint,text)
TO w2cpay_fa_workflow_owner;
