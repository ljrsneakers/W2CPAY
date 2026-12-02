-- Schema56 source unit: protected Fence owner-to-owner entry functions.
-- Install after the Admission owner entries. No LOGIN receives schema usage or
-- EXECUTE; the final Workflow facade is the only intended runtime caller.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_admission_owner;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_fence_owner;
GRANT USAGE ON TYPE
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
TO w2cpay_fa_fence_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(text, text, text, text, text, text, text, text, text, text, bigint, text, text)
TO w2cpay_fa_fence_owner;

SET LOCAL ROLE w2cpay_fa_fence_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  armed_fence_sha256 text,
  armed_fence_raw bytea,
  fence_spec_sha256 text,
  fence_spec_raw bytea,
  phase text,
  durable_intent_sha256 text,
  intent_id text,
  effect_id text,
  principal_id text,
  witness_namespace text,
  operation text,
  idempotency_key text,
  mutation_request_sha256 text,
  endpoint_manifest_sha256 text,
  policy_revision bigint,
  current_witness_policy_sha256 text,
  principal_binding_sha256 text,
  server_ca_generation bigint,
  server_ca_bundle_sha256 text,
  mapping_generation bigint,
  client_certificate_spki_sha256 text,
  consumed_fence_raw bytea,
  consumed_fence_sha256 text,
  consumed_record_sha256 text,
  stored_consumption_outcome_sha256 text,
  armed_at timestamp with time zone,
  consumed_at timestamp with time zone
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  f.armed_fence_sha256::text,
  f.armed_fence_raw,
  f.fence_spec_sha256::text,
  f.fence_spec_raw,
  f.phase,
  f.durable_intent_sha256::text,
  f.intent_id::text,
  f.effect_id::text,
  f.principal_id::text,
  f.witness_namespace::text,
  f.operation,
  f.idempotency_key::text,
  f.mutation_request_sha256::text,
  f.endpoint_manifest_sha256::text,
  f.policy_revision,
  f.current_witness_policy_sha256::text,
  f.principal_binding_sha256::text,
  f.server_ca_generation,
  f.server_ca_bundle_sha256::text,
  f.mapping_generation,
  f.client_certificate_spki_sha256::text,
  f.consumed_fence_raw,
  f.consumed_fence_sha256::text,
  f.consumed_record_sha256::text,
  f.stored_consumption_outcome_sha256::text,
  f.armed_at,
  f.consumed_at
FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
WHERE f.effect_id = requested_effect_id
ORDER BY f.effect_id
FOR UPDATE OF f;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._insert_or_load_armed_fence_v2(
  requested_durable_intent_sha256 text,
  requested_intent_id text,
  requested_effect_id text,
  requested_principal_id text,
  requested_witness_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text,
  requested_policy_revision bigint,
  requested_current_witness_policy_sha256 text,
  requested_fence_spec_raw bytea,
  requested_fence_spec_sha256 text,
  requested_armed_fence_raw bytea,
  requested_armed_fence_sha256 text
) RETURNS TABLE (
  disposition text,
  phase text,
  armed_fence_raw bytea,
  armed_fence_sha256 text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE endpoint record;
DECLARE canonical_spec_raw bytea;
DECLARE canonical_armed_raw bytea;
DECLARE inserted_sha text;
DECLARE by_intent
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE by_effect
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE by_request
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  SELECT * INTO STRICT endpoint
  FROM
    w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(
      requested_durable_intent_sha256,
      requested_intent_id,
      requested_effect_id,
      requested_principal_id,
      requested_witness_namespace,
      requested_operation,
      requested_idempotency_key,
      requested_mutation_request_sha256,
      requested_endpoint_manifest_sha256,
      requested_policy_revision
    );
  canonical_spec_raw := pg_catalog.convert_to(
    '{"schema":'
    || pg_catalog.to_json(
      'w2cpay.finality-anchor-witness-dispatch-fence-spec.v2'::text
    )::text
    || ',"durable_intent_sha256":'
    || pg_catalog.to_json(requested_durable_intent_sha256)::text
    || ',"intent_id":' || pg_catalog.to_json(requested_intent_id)::text
    || ',"effect_id":' || pg_catalog.to_json(requested_effect_id)::text
    || ',"principal_id":' || pg_catalog.to_json(requested_principal_id)::text
    || ',"witness_namespace":'
    || pg_catalog.to_json(requested_witness_namespace)::text
    || ',"operation":' || pg_catalog.to_json(requested_operation)::text
    || ',"idempotency_key":'
    || pg_catalog.to_json(requested_idempotency_key)::text
    || ',"mutation_request_sha256":'
    || pg_catalog.to_json(requested_mutation_request_sha256)::text
    || ',"witness_endpoint_manifest_sha256":'
    || pg_catalog.to_json(requested_endpoint_manifest_sha256)::text
    || ',"witness_policy_revision":' || requested_policy_revision::text
    || '}',
    'UTF8'
  );
  canonical_armed_raw := pg_catalog.convert_to(
    pg_catalog.convert_from(canonical_spec_raw, 'UTF8')::text,
    'UTF8'
  );
  canonical_armed_raw := pg_catalog.convert_to(
    pg_catalog.rtrim(
      pg_catalog.convert_from(canonical_armed_raw, 'UTF8'),
      '}'
    )
    || ',"current_witness_policy_sha256":'
    || pg_catalog.to_json(requested_current_witness_policy_sha256)::text
    || '}',
    'UTF8'
  );
  canonical_armed_raw := pg_catalog.convert_to(
    pg_catalog.replace(
      pg_catalog.convert_from(canonical_armed_raw, 'UTF8'),
      'dispatch-fence-spec.v2',
      'dispatch-fence-identity.v2'
    ),
    'UTF8'
  );

  IF requested_current_witness_policy_sha256 IS DISTINCT FROM
       endpoint.current_witness_policy_sha256
     OR requested_fence_spec_raw IS DISTINCT FROM canonical_spec_raw
     OR requested_armed_fence_raw IS DISTINCT FROM canonical_armed_raw
     OR requested_fence_spec_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
         requested_fence_spec_raw
       )
     OR requested_armed_fence_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
         requested_armed_fence_raw
       ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'fence digest/current authority conflict';
  END IF;

  INSERT INTO w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (
    armed_fence_sha256,
    armed_fence_raw,
    fence_spec_sha256,
    fence_spec_raw,
    phase,
    durable_intent_sha256,
    intent_id,
    effect_id,
    principal_id,
    witness_namespace,
    operation,
    idempotency_key,
    mutation_request_sha256,
    endpoint_manifest_sha256,
    policy_revision,
    current_witness_policy_sha256,
    principal_binding_sha256,
    server_ca_generation,
    server_ca_bundle_sha256,
    mapping_generation,
    client_certificate_spki_sha256
  ) VALUES (
    requested_armed_fence_sha256,
    requested_armed_fence_raw,
    requested_fence_spec_sha256,
    requested_fence_spec_raw,
    'ARMED',
    requested_durable_intent_sha256,
    requested_intent_id,
    requested_effect_id,
    requested_principal_id,
    requested_witness_namespace,
    requested_operation,
    requested_idempotency_key,
    requested_mutation_request_sha256,
    requested_endpoint_manifest_sha256,
    requested_policy_revision,
    requested_current_witness_policy_sha256,
    endpoint.current_principal_binding_sha256,
    endpoint.server_ca_generation,
    endpoint.server_ca_bundle_sha256,
    endpoint.mapping_generation,
    endpoint.mapping_client_spki_sha256
  ) ON CONFLICT DO NOTHING
  RETURNING dispatch_fences.armed_fence_sha256::text INTO inserted_sha;

  SELECT * INTO by_intent
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  WHERE f.intent_id = requested_intent_id
  FOR UPDATE;
  SELECT * INTO by_effect
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  WHERE f.effect_id = requested_effect_id
  FOR UPDATE;
  SELECT * INTO by_request
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  WHERE f.principal_id = requested_principal_id
    AND f.idempotency_key = requested_idempotency_key
  FOR UPDATE;
  IF by_intent.armed_fence_sha256 IS NULL
     OR by_intent IS DISTINCT FROM by_effect
     OR by_intent IS DISTINCT FROM by_request
     OR by_intent.phase IS DISTINCT FROM 'ARMED'
     OR by_intent.armed_fence_sha256 IS DISTINCT FROM requested_armed_fence_sha256
     OR by_intent.armed_fence_raw IS DISTINCT FROM requested_armed_fence_raw
     OR by_intent.fence_spec_sha256 IS DISTINCT FROM requested_fence_spec_sha256
     OR by_intent.fence_spec_raw IS DISTINCT FROM requested_fence_spec_raw
     OR by_intent.durable_intent_sha256 IS DISTINCT FROM
          requested_durable_intent_sha256
     OR by_intent.current_witness_policy_sha256 IS DISTINCT FROM
          requested_current_witness_policy_sha256
     OR by_intent.principal_binding_sha256 IS DISTINCT FROM
          endpoint.current_principal_binding_sha256
     OR by_intent.server_ca_generation IS DISTINCT FROM endpoint.server_ca_generation
     OR by_intent.server_ca_bundle_sha256 IS DISTINCT FROM
          endpoint.server_ca_bundle_sha256
     OR by_intent.mapping_generation IS DISTINCT FROM endpoint.mapping_generation
     OR by_intent.client_certificate_spki_sha256 IS DISTINCT FROM
          endpoint.mapping_client_spki_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'armed fence association conflict';
  END IF;
  RETURN QUERY SELECT
    CASE WHEN inserted_sha IS NULL THEN 'EXISTING_ARMED' ELSE 'NEW_ARMED' END,
    by_intent.phase,
    by_intent.armed_fence_raw,
    by_intent.armed_fence_sha256::text;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
  expected_intent_id text,
  expected_durable_intent_sha256 text,
  expected_intent_sha256 text,
  expected_effect_id text,
  expected_principal_id text,
  expected_state_namespace text,
  expected_operation text,
  expected_idempotency_key text,
  expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,
  expected_policy_revision bigint,
  expected_record_sha256 text,
  expected_outcome_sha256 text,
  requested_consumed_fence_raw bytea,
  requested_consumed_fence_sha256 text
) RETURNS bytea
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE fence
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE document jsonb;
DECLARE canonical_consumed_raw bytea;
BEGIN
  PERFORM *
  FROM
    w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
      expected_intent_id,
      expected_durable_intent_sha256,
      expected_intent_sha256,
      expected_effect_id,
      expected_principal_id,
      expected_state_namespace,
      expected_operation,
      expected_idempotency_key,
      expected_mutation_request_sha256,
      expected_endpoint_policy_sha256,
      expected_policy_revision,
      expected_record_sha256,
      expected_outcome_sha256
    );

  SELECT * INTO STRICT fence
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE intent_id = expected_intent_id AND effect_id = expected_effect_id
  FOR UPDATE;

  IF fence.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256
     OR fence.principal_id IS DISTINCT FROM expected_principal_id
     OR fence.witness_namespace IS DISTINCT FROM expected_state_namespace
     OR fence.operation IS DISTINCT FROM expected_operation
     OR fence.idempotency_key IS DISTINCT FROM expected_idempotency_key
     OR fence.mutation_request_sha256 IS DISTINCT FROM
          expected_mutation_request_sha256
     OR fence.current_witness_policy_sha256 IS DISTINCT FROM
          expected_endpoint_policy_sha256
     OR fence.policy_revision IS DISTINCT FROM expected_policy_revision THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'consumption fence mismatch';
  END IF;

  IF fence.phase = 'CONSUMED' THEN
    IF fence.consumed_fence_raw IS DISTINCT FROM requested_consumed_fence_raw
       OR fence.consumed_fence_sha256 IS DISTINCT FROM
            requested_consumed_fence_sha256
       OR fence.consumed_record_sha256 IS DISTINCT FROM expected_record_sha256
       OR fence.stored_consumption_outcome_sha256 IS DISTINCT FROM
            expected_outcome_sha256 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2101',
        MESSAGE = 'consumed fence replay conflict';
    END IF;
    RETURN fence.consumed_fence_raw;
  END IF;

  IF fence.phase IS DISTINCT FROM 'ARMED'
     OR requested_consumed_fence_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
         requested_consumed_fence_raw
       ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'fence is not exact ARMED';
  END IF;

  BEGIN
    document := pg_catalog.convert_from(requested_consumed_fence_raw, 'UTF8')::jsonb;
  EXCEPTION
    WHEN OTHERS THEN
      RAISE EXCEPTION USING ERRCODE = 'P2102',
        MESSAGE = 'consumed fence document mismatch';
  END;
  canonical_consumed_raw := pg_catalog.convert_to(
    '{"schema":'
    || pg_catalog.to_json(
      'w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2'::text
    )::text
    || ',"fence_identity_sha256":'
    || pg_catalog.to_json(fence.armed_fence_sha256::text)::text
    || ',"record_sha256":'
    || pg_catalog.to_json(expected_record_sha256)::text
    || ',"stored_consumption_outcome_sha256":'
    || pg_catalog.to_json(expected_outcome_sha256)::text
    || '}',
    'UTF8'
  );
  IF document IS DISTINCT FROM pg_catalog.jsonb_build_object(
       'schema',
       'w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2',
       'fence_identity_sha256',
       fence.armed_fence_sha256,
       'record_sha256',
       expected_record_sha256,
       'stored_consumption_outcome_sha256',
       expected_outcome_sha256
     )
     OR requested_consumed_fence_raw IS DISTINCT FROM canonical_consumed_raw THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102',
      MESSAGE = 'consumed fence document mismatch';
  END IF;

  PERFORM pg_catalog.set_config(
    'w2cpay.witness_dispatch_fence_pg_v2_consume',
    'on',
    true
  );
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  SET phase = 'CONSUMED',
      consumed_fence_raw = requested_consumed_fence_raw,
      consumed_fence_sha256 = requested_consumed_fence_sha256,
      consumed_record_sha256 = expected_record_sha256,
      stored_consumption_outcome_sha256 = expected_outcome_sha256,
      consumed_at = pg_catalog.clock_timestamp()
  WHERE armed_fence_sha256 = fence.armed_fence_sha256 AND phase = 'ARMED';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101',
      MESSAGE = 'fence consume conflict';
  END IF;
  PERFORM pg_catalog.set_config(
    'w2cpay.witness_dispatch_fence_pg_v2_consume',
    'off',
    true
  );
  RETURN requested_consumed_fence_raw;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(text),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._insert_or_load_armed_fence_v2(text, text, text, text, text, text, text, text, text, bigint, text, bytea, text, bytea, text),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(text, text, text, text, text, text, text, text, text, text, bigint, text, text, bytea, text)
FROM PUBLIC;

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
TO w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(text)
TO w2cpay_fa_workflow_owner;
