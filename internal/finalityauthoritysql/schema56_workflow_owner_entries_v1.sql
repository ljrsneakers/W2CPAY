-- Schema56 source unit: owner-only Workflow permanent-result loader.
--
-- This source is intentionally not the runtime facade.  It provides the exact
-- replay half used by the Schema57 facade after the latter has asserted the
-- runtime binding and locked the authoritative effect.  No LOGIN role receives
-- schema, relation, type, or function access from this file.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_intent_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(text)
TO w2cpay_fa_workflow_owner;

SET LOCAL ROLE w2cpay_fa_admission_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text)
TO w2cpay_fa_workflow_owner;

SET LOCAL ROLE w2cpay_fa_fence_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(text)
TO w2cpay_fa_workflow_owner;

SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(
  expected_business_root_id text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  binding
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings%ROWTYPE;
BEGIN
  IF session_user <> 'w2cpay_fa_exact_paid_workflow_login'
    OR expected_business_root_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
  THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'V28 exact-paid runtime binding rejected';
  END IF;

  SELECT runtime_binding.*
  INTO binding
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
    AS runtime_binding
  WHERE runtime_binding.database_role = session_user
  FOR SHARE;

  IF binding.database_role IS NULL
    OR binding.business_root_id IS DISTINCT FROM expected_business_root_id
    OR binding.runtime_mode IS DISTINCT FROM 'WORKFLOW_AUTHORITY'
    OR binding.active IS NOT TRUE
  THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'V28 exact-paid runtime binding rejected';
  END IF;
  RETURN true;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._load_v28_exact_paid_replay_v1(
  expected_business_root_id text,
  expected_effect_id text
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
AS $function$
DECLARE
  stored
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts%ROWTYPE;
  ack
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks%ROWTYPE;
  receipt jsonb;
BEGIN
  IF expected_business_root_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR expected_effect_id !~ '^[0-9a-f]{64}$'
    OR expected_effect_id = pg_catalog.repeat('0', 64)
  THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'invalid V28 exact-paid replay handle';
  END IF;

  SELECT receipt_row.*
  INTO stored
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
    AS receipt_row
  WHERE receipt_row.effect_id = expected_effect_id
  FOR SHARE;

  IF stored.effect_id IS NULL THEN
    RETURN;
  END IF;
  IF stored.business_root_id IS DISTINCT FROM expected_business_root_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'V28 exact-paid replay business root conflict';
  END IF;

  SELECT ack_row.*
  INTO ack
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
    AS ack_row
  WHERE ack_row.effect_id = expected_effect_id
  FOR SHARE;

  IF ack.effect_id IS NULL
    OR ack.receipt_sha256 IS DISTINCT FROM stored.receipt_sha256
  THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'V28 exact-paid replay protected ACK unavailable';
  END IF;

  BEGIN
    receipt := pg_catalog.convert_from(stored.receipt_raw, 'UTF8')::jsonb;
  EXCEPTION
    WHEN character_not_in_repertoire OR untranslatable_character
      OR invalid_text_representation THEN
      RAISE EXCEPTION USING ERRCODE = 'P2301',
        MESSAGE = 'V28 exact-paid replay receipt is not canonical JSON';
  END;

  IF pg_catalog.jsonb_typeof(receipt) IS DISTINCT FROM 'object'
    OR receipt ->> 'schema' IS DISTINCT FROM
      'w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1'
    OR receipt ->> 'business_root_id' IS DISTINCT FROM stored.business_root_id::text
    OR receipt ->> 'effect_id' IS DISTINCT FROM stored.effect_id::text
    OR receipt ->> 'intent_id' IS DISTINCT FROM stored.intent_id::text
    OR receipt ->> 'durable_intent_sha256' IS DISTINCT FROM
      stored.durable_intent_sha256::text
    OR receipt ->> 'mutation_request_sha256' IS DISTINCT FROM
      stored.mutation_request_sha256::text
    OR receipt ->> 'protected_effect_payload_sha256' IS DISTINCT FROM
      stored.payload_sha256::text
    OR receipt ->> 'record_sha256' IS DISTINCT FROM stored.record_sha256::text
    OR receipt ->> 'stored_consumption_outcome_sha256' IS DISTINCT FROM
      stored.stored_consumption_outcome_sha256::text
    OR receipt ->> 'consumed_fence_sha256' IS DISTINCT FROM
      stored.consumed_fence_sha256::text
    OR receipt ->> 'protected_consumer_outbox_id' IS DISTINCT FROM ack.outbox_id::text
    OR receipt ->> 'operation_kind' IS DISTINCT FROM 'apply-v28-exact-paid-v1'
    OR pg_catalog.encode(public.digest(stored.receipt_raw, 'sha256'), 'hex')
      IS DISTINCT FROM stored.receipt_sha256::text
  THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'V28 exact-paid replay permanent bundle mismatch';
  END IF;

  RETURN QUERY SELECT 'APPLIED_EXACT'::text, stored.receipt_raw, false;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
  requested_effect_id text
)
RETURNS TABLE(
  effect_id text,
  intent_id text,
  principal_id text,
  state_namespace text,
  operation text,
  idempotency_key text,
  durable_intent_sha256 text,
  mutation_request_sha256 text,
  effect_payload_operation_id text,
  effect_payload_target_aggregate_id text,
  effect_payload_expected_aggregate_version bigint,
  effect_payload_expected_aggregate_state_sha256 text,
  effect_payload_next_aggregate_version bigint,
  effect_payload_next_aggregate_state_sha256 text,
  protected_consumer_outbox_id text,
  protected_envelope_raw bytea,
  protected_envelope_sha256 text,
  record_raw bytea,
  record_sha256 text,
  stored_consumption_outcome_sha256 text,
  consumed_fence_raw bytea,
  consumed_fence_sha256 text,
  admitted_at timestamp with time zone,
  consumed_at timestamp with time zone
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  source record;
  carrier record;
  stored record;
  fence record;
BEGIN
  IF requested_effect_id !~ '^[0-9a-f]{64}$'
    OR requested_effect_id = pg_catalog.repeat('0', 64)
  THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'invalid V28 exact-paid authority handle';
  END IF;

  -- Authority locks precede every Schema54 money lock.  The source owners
  -- retain relation ownership; Workflow receives only these exact entries.
  SELECT * INTO STRICT source
  FROM w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(
    requested_effect_id
  );
  SELECT * INTO STRICT carrier
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(
    requested_effect_id
  );
  SELECT * INTO STRICT stored
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(
    requested_effect_id
  );
  SELECT * INTO STRICT fence
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(
    requested_effect_id
  );

  IF source.effect_id IS DISTINCT FROM requested_effect_id
    OR source.effect_id IS DISTINCT FROM source.durable_effect_id
    OR source.effect_intent_id IS DISTINCT FROM source.durable_intent_id
    OR source.effect_principal_id IS DISTINCT FROM source.durable_principal_id
    OR source.effect_state_namespace IS DISTINCT FROM source.durable_state_namespace
    OR source.effect_operation IS DISTINCT FROM source.durable_operation
    OR source.effect_idempotency_key IS DISTINCT FROM source.durable_idempotency_key
    OR source.effect_mutation_request_sha256 IS DISTINCT FROM
      source.durable_mutation_request_sha256
    OR source.effect_policy_revision IS DISTINCT FROM source.durable_policy_revision
    OR source.effect_endpoint_manifest_sha256 IS DISTINCT FROM
      source.durable_endpoint_manifest_sha256
    OR source.effect_active IS NOT TRUE
    OR source.durable_phase IS DISTINCT FROM 'RESOLVE_ONLY'
    OR carrier.effect_id IS DISTINCT FROM source.effect_id
    OR carrier.intent_id IS DISTINCT FROM source.effect_intent_id
    OR carrier.outbox_id IS DISTINCT FROM stored.outbox_id
    OR carrier.payload_raw IS DISTINCT FROM stored.outbox_payload_raw
    OR carrier.payload_sha256 IS DISTINCT FROM stored.outbox_payload_sha256
    OR carrier.payload_sha256 IS DISTINCT FROM pg_catalog.encode(
      public.digest(carrier.payload_raw, 'sha256'),
      'hex'
    )
    OR stored.journal_effect_id IS DISTINCT FROM source.effect_id
    OR stored.journal_intent_id IS DISTINCT FROM source.effect_intent_id
    OR stored.journal_principal_id IS DISTINCT FROM source.effect_principal_id
    OR stored.journal_state_namespace IS DISTINCT FROM source.effect_state_namespace
    OR stored.journal_operation IS DISTINCT FROM source.effect_operation
    OR stored.journal_idempotency_key IS DISTINCT FROM source.effect_idempotency_key
    OR stored.journal_mutation_request_sha256 IS DISTINCT FROM
      source.effect_mutation_request_sha256
    OR stored.journal_policy_revision IS DISTINCT FROM source.effect_policy_revision
    OR stored.journal_durable_intent_sha256 IS DISTINCT FROM
      source.durable_canonical_intent_sha256
    OR fence.effect_id IS DISTINCT FROM source.effect_id
    OR fence.intent_id IS DISTINCT FROM source.effect_intent_id
    OR fence.principal_id IS DISTINCT FROM source.effect_principal_id
    OR fence.witness_namespace IS DISTINCT FROM source.effect_state_namespace
    OR fence.operation IS DISTINCT FROM source.effect_operation
    OR fence.idempotency_key IS DISTINCT FROM source.effect_idempotency_key
    OR fence.mutation_request_sha256 IS DISTINCT FROM source.effect_mutation_request_sha256
    OR fence.policy_revision IS DISTINCT FROM source.effect_policy_revision
    OR fence.endpoint_manifest_sha256 IS DISTINCT FROM
      source.effect_endpoint_manifest_sha256
    OR fence.durable_intent_sha256 IS DISTINCT FROM source.durable_canonical_intent_sha256
    OR fence.phase IS DISTINCT FROM 'CONSUMED'
    OR fence.consumed_record_sha256 IS DISTINCT FROM stored.journal_record_sha256
    OR fence.stored_consumption_outcome_sha256 IS DISTINCT FROM
      stored.journal_outcome_sha256
    OR fence.consumed_fence_raw IS NULL
    OR fence.consumed_fence_sha256 IS DISTINCT FROM pg_catalog.encode(
      public.digest(fence.consumed_fence_raw, 'sha256'),
      'hex'
    )
    OR stored.journal_admitted_at > fence.consumed_at
  THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'V28 exact-paid authority bundle mismatch';
  END IF;

  RETURN QUERY SELECT
    source.effect_id,
    source.effect_intent_id,
    source.effect_principal_id,
    source.effect_state_namespace,
    source.effect_operation,
    source.effect_idempotency_key,
    source.durable_canonical_intent_sha256,
    source.effect_mutation_request_sha256,
    source.effect_payload_operation_id,
    source.effect_payload_target_aggregate_id,
    source.effect_payload_expected_aggregate_version,
    source.effect_payload_expected_aggregate_state_sha256,
    source.effect_payload_next_aggregate_version,
    source.effect_payload_next_aggregate_state_sha256,
    carrier.outbox_id,
    carrier.payload_raw,
    carrier.payload_sha256,
    stored.journal_record_raw,
    stored.journal_record_sha256,
    stored.journal_outcome_sha256,
    fence.consumed_fence_raw,
    fence.consumed_fence_sha256,
    stored.journal_admitted_at,
    fence.consumed_at;
EXCEPTION
  WHEN no_data_found OR too_many_rows THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301',
      MESSAGE = 'V28 exact-paid authority bundle unavailable';
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(
    text
  ),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._load_v28_exact_paid_replay_v1(
    text, text
  ),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
    text
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
