-- Schema56 source unit: protected Intent owner-to-owner entry functions.
-- It must be installed after schema56_intent_authority_relations_v1.sql. No
-- LOGIN role receives schema usage or EXECUTE from this source unit.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_intent_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(
  expected_principal text,
  expected_effect_id text,
  expected_policy_revision bigint
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE current_revision bigint;
DECLARE next_revision bigint;
BEGIN
  SELECT current_policy_revision
  INTO current_revision
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = expected_principal
  FOR UPDATE;
  IF NOT FOUND
     OR current_revision IS DISTINCT FROM expected_policy_revision
     OR current_revision >= 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'policy revision conflict';
  END IF;
  next_revision := current_revision + 1;
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  SET current_policy_revision = next_revision
  WHERE principal_id = expected_principal;
  PERFORM pg_catalog.set_config(
    'w2cpay.witness_intent_pg_v2_effect_update',
    'on',
    true
  );
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  SET active = false,
      policy_revision = next_revision
  WHERE effect_id = expected_effect_id
    AND principal_id = expected_principal
    AND active;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001',
      MESSAGE = 'active effect authorization missing';
  END IF;
  PERFORM pg_catalog.set_config(
    'w2cpay.witness_intent_pg_v2_effect_update',
    'off',
    true
  );
  RETURN true;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
  intent_id text,
  effect_id text,
  principal_id text,
  idempotency_key text
) RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE lock_ids bigint[];
DECLARE lock_id bigint;
BEGIN
  lock_ids := ARRAY[
    pg_catalog.hashtextextended(
      'intent:' || pg_catalog.length(intent_id)::text || ':' || intent_id,
      771771::bigint
    ),
    pg_catalog.hashtextextended(
      'effect:' || pg_catalog.length(effect_id)::text || ':' || effect_id,
      771772::bigint
    ),
    pg_catalog.hashtextextended(
      'request:' || pg_catalog.length(principal_id)::text || ':' || principal_id
      || ':' || pg_catalog.length(idempotency_key)::text || ':' || idempotency_key,
      771773::bigint
    )
  ];
  FOR lock_id IN
    SELECT DISTINCT lock_value
    FROM pg_catalog.unnest(lock_ids) AS locked(lock_value)
    ORDER BY lock_value
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(lock_id);
  END LOOP;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
  expected_principal text,
  expected_effect_id text,
  expected_intent_id text,
  expected_idempotency_key text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    expected_intent_id,
    expected_effect_id,
    expected_principal,
    expected_idempotency_key
  );
  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = expected_principal
  FOR SHARE;
  SELECT * INTO effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_id = expected_effect_id
  FOR SHARE;
  SELECT * INTO by_intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE intent_id = expected_intent_id
  FOR SHARE;
  SELECT * INTO by_effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE effect_id = expected_effect_id
  FOR SHARE;
  SELECT * INTO by_request
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE principal_id = expected_principal
    AND idempotency_key = expected_idempotency_key
  FOR SHARE;
  IF root.principal_id IS NULL
     OR effect.effect_id IS NULL
     OR by_intent.intent_id IS NULL
     OR by_effect.intent_id IS DISTINCT FROM by_intent.intent_id
     OR by_request.intent_id IS DISTINCT FROM by_intent.intent_id
     OR effect.intent_id IS DISTINCT FROM by_intent.intent_id
     OR effect.principal_id IS DISTINCT FROM by_intent.principal_id
     OR effect.idempotency_key IS DISTINCT FROM by_intent.idempotency_key THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'admission authority rows unavailable';
  END IF;
  RETURN true;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
  requested_intent_id text,
  requested_effect_id text,
  expected_principal text,
  requested_idempotency_key text
) RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  SELECT * INTO by_intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.intent_id = requested_intent_id
  FOR SHARE;
  SELECT * INTO by_effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.effect_id = requested_effect_id
  FOR SHARE;
  SELECT * INTO by_request
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.principal_id = expected_principal
    AND durable_intents.idempotency_key = requested_idempotency_key
  FOR SHARE;
  IF by_intent.intent_id IS NULL
     OR by_effect.intent_id IS NULL
     OR by_request.intent_id IS NULL
     OR by_intent.intent_id IS DISTINCT FROM by_effect.intent_id
     OR by_intent.intent_id IS DISTINCT FROM by_request.intent_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001',
      MESSAGE = 'dispatch durable rows unavailable';
  END IF;
  RETURN true;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
  expected_intent_id text,
  expected_effect_id text,
  expected_principal text,
  expected_idempotency_key text,
  requested_record_raw bytea,
  requested_record_sha256 text
) RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM
    w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
      expected_principal,
      expected_effect_id,
      expected_intent_id,
      expected_idempotency_key
    );
  SELECT * INTO STRICT by_intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE intent_id = expected_intent_id
  FOR UPDATE;
  IF requested_record_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_record_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'observed Record pin comparator mismatch';
  END IF;
  IF by_intent.observed_record_raw IS NOT NULL THEN
    IF by_intent.observed_record_raw IS DISTINCT FROM requested_record_raw
       OR by_intent.observed_record_sha256 IS DISTINCT FROM requested_record_sha256 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2201',
        MESSAGE = 'observed Record pin replacement forbidden';
    END IF;
    RETURN 'EXACT_EXISTING';
  END IF;
  PERFORM pg_catalog.set_config('w2cpay.witness_admission_pin_v2', 'on', true);
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  SET observed_record_raw = requested_record_raw,
      observed_record_sha256 = requested_record_sha256
  WHERE intent_id = expected_intent_id;
  PERFORM pg_catalog.set_config('w2cpay.witness_admission_pin_v2', 'off', true);
  RETURN 'PINNED_NEW';
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  effect_id text,
  effect_intent_id text,
  effect_principal_id text,
  effect_state_namespace text,
  effect_operation text,
  effect_idempotency_key text,
  effect_mutation_request_sha256 text,
  effect_canonical_request_raw bytea,
  effect_policy_revision bigint,
  effect_endpoint_manifest_sha256 text,
  effect_payload_operation_id text,
  effect_payload_target_aggregate_id text,
  effect_payload_expected_aggregate_version bigint,
  effect_payload_expected_aggregate_state_sha256 text,
  effect_payload_next_aggregate_version bigint,
  effect_payload_next_aggregate_state_sha256 text,
  effect_active boolean,
  durable_intent_id text,
  durable_effect_id text,
  durable_principal_id text,
  durable_state_namespace text,
  durable_operation text,
  durable_idempotency_key text,
  durable_mutation_request_sha256 text,
  durable_canonical_request_raw bytea,
  durable_endpoint_manifest_sha256 text,
  durable_policy_revision bigint,
  durable_phase text,
  durable_canonical_intent_sha256 text,
  durable_canonical_intent_raw bytea,
  durable_created_at timestamp with time zone
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  e.effect_id::text,
  e.intent_id::text,
  e.principal_id::text,
  e.state_namespace::text,
  e.operation,
  e.idempotency_key::text,
  e.mutation_request_sha256::text,
  e.canonical_request_raw,
  e.policy_revision,
  e.endpoint_manifest_sha256::text,
  e.effect_payload_operation_id::text,
  e.effect_payload_target_aggregate_id::text,
  e.effect_payload_expected_aggregate_version,
  e.effect_payload_expected_aggregate_state_sha256::text,
  e.effect_payload_next_aggregate_version,
  e.effect_payload_next_aggregate_state_sha256::text,
  e.active,
  d.intent_id::text,
  d.effect_id::text,
  d.principal_id::text,
  d.state_namespace::text,
  d.operation,
  d.idempotency_key::text,
  d.mutation_request_sha256::text,
  d.canonical_request_raw,
  d.endpoint_manifest_sha256::text,
  d.policy_revision,
  d.phase,
  d.canonical_intent_sha256::text,
  d.canonical_intent_raw,
  d.created_at
FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  ON d.effect_id = e.effect_id
 AND d.intent_id = e.intent_id
WHERE e.effect_id = requested_effect_id
ORDER BY e.effect_id
FOR UPDATE OF e, d;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2._admission_authority_source_v2(
  requested_effect_id text
) RETURNS TABLE (
  root_active boolean,
  root_policy_revision bigint,
  root_policy_sha256 text,
  effect_principal_id text,
  effect_intent_id text,
  effect_idempotency_key text,
  effect_state_namespace text,
  effect_operation text,
  effect_mutation_request_sha256 text,
  effect_policy_revision bigint,
  effect_active boolean,
  intent_effect_id text,
  intent_principal_id text,
  intent_state_namespace text,
  intent_operation text,
  intent_idempotency_key text,
  intent_mutation_request_sha256 text,
  intent_policy_revision bigint,
  intent_canonical_sha256 text,
  intent_observed_record_raw bytea,
  intent_observed_record_sha256 text,
  intent_phase text
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  r.active,
  r.current_policy_revision,
  r.current_witness_policy_sha256::text,
  e.principal_id::text,
  e.intent_id::text,
  e.idempotency_key::text,
  e.state_namespace::text,
  e.operation,
  e.mutation_request_sha256::text,
  e.policy_revision,
  e.active,
  d.effect_id::text,
  d.principal_id::text,
  d.state_namespace::text,
  d.operation,
  d.idempotency_key::text,
  d.mutation_request_sha256::text,
  d.policy_revision,
  d.canonical_intent_sha256::text,
  d.observed_record_raw,
  d.observed_record_sha256::text,
  d.phase
FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  ON d.effect_id = e.effect_id AND d.intent_id = e.intent_id
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots AS r
  ON r.principal_id = e.principal_id
WHERE e.effect_id = requested_effect_id
ORDER BY e.effect_id
FOR SHARE OF r, e, d;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_intent_pg_v2._dispatch_authority_source_v2(
  requested_durable_intent_sha256 text,
  requested_intent_id text,
  requested_effect_id text,
  requested_principal_id text,
  requested_witness_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text,
  requested_policy_revision bigint
) RETURNS TABLE (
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
  canonical_intent_raw bytea,
  canonical_request_raw bytea,
  current_witness_policy_sha256 text,
  current_principal_binding_sha256 text,
  https_authority text,
  server_name text,
  alpn text,
  server_spki_sha256 text,
  server_ca_bundle_sha256 text,
  server_ca_generation bigint,
  client_principal_id text,
  client_certificate_spki_sha256 text,
  client_spki_mapping_generation bigint,
  manifest_witness_namespace text,
  manifest_witness_policy_sha256 text,
  prepare_path text,
  finalize_path text,
  resolve_path text,
  manifest_raw bytea,
  manifest_sha256 text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE ca_generation
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations%ROWTYPE;
DECLARE durable
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id,
    requested_effect_id,
    requested_principal_id,
    requested_idempotency_key
  );
  SELECT * INTO STRICT root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots AS r
  WHERE r.principal_id = requested_principal_id
  FOR SHARE;
  SELECT * INTO STRICT effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
  WHERE e.effect_id = requested_effect_id
  FOR SHARE;
  SELECT * INTO STRICT manifest
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests AS m
  WHERE m.manifest_sha256 = requested_endpoint_manifest_sha256
  FOR SHARE;
  SELECT * INTO STRICT ca_generation
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations AS c
  WHERE c.server_ca_generation = manifest.server_ca_generation
    AND c.server_ca_bundle_sha256 = manifest.server_ca_bundle_sha256
  FOR SHARE;
  SELECT * INTO STRICT durable
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  WHERE d.intent_id = requested_intent_id
    AND d.effect_id = requested_effect_id
    AND d.principal_id = requested_principal_id
    AND d.idempotency_key = requested_idempotency_key
  FOR SHARE;

  IF root.active IS NOT TRUE
     OR root.state_namespace IS DISTINCT FROM requested_witness_namespace
     OR root.allowed_operation IS DISTINCT FROM requested_operation
     OR root.current_policy_revision IS DISTINCT FROM requested_policy_revision
     OR root.endpoint_manifest_sha256 IS DISTINCT FROM
          requested_endpoint_manifest_sha256
     OR effect.active IS NOT TRUE
     OR effect.intent_id IS DISTINCT FROM requested_intent_id
     OR effect.principal_id IS DISTINCT FROM requested_principal_id
     OR effect.idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR effect.state_namespace IS DISTINCT FROM requested_witness_namespace
     OR effect.operation IS DISTINCT FROM requested_operation
     OR effect.mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR effect.policy_revision IS DISTINCT FROM requested_policy_revision
     OR effect.endpoint_manifest_sha256 IS DISTINCT FROM
          requested_endpoint_manifest_sha256
     OR effect.mutation_request_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
         effect.operation,
         effect.canonical_request_raw
       )
     OR manifest.manifest_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(manifest.manifest_raw)
     OR manifest.client_principal_id IS DISTINCT FROM requested_principal_id
     OR manifest.witness_namespace IS DISTINCT FROM requested_witness_namespace
     OR manifest.witness_policy_sha256 IS DISTINCT FROM
          root.current_witness_policy_sha256
     OR durable.effect_id IS DISTINCT FROM requested_effect_id
     OR durable.principal_id IS DISTINCT FROM requested_principal_id
     OR durable.state_namespace IS DISTINCT FROM requested_witness_namespace
     OR durable.operation IS DISTINCT FROM requested_operation
     OR durable.idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR durable.mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR durable.canonical_request_raw IS DISTINCT FROM effect.canonical_request_raw
     OR durable.endpoint_manifest_sha256 IS DISTINCT FROM
          requested_endpoint_manifest_sha256
     OR durable.policy_revision IS DISTINCT FROM requested_policy_revision
     OR durable.phase IS DISTINCT FROM 'RESOLVE_ONLY'
     OR durable.canonical_intent_sha256 IS DISTINCT FROM
          requested_durable_intent_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001',
      MESSAGE = 'exact dispatch authority conflict';
  END IF;

  RETURN QUERY SELECT
    durable.canonical_intent_sha256::text,
    durable.intent_id::text,
    durable.effect_id::text,
    durable.principal_id::text,
    durable.state_namespace::text,
    durable.operation,
    durable.idempotency_key::text,
    durable.mutation_request_sha256::text,
    durable.endpoint_manifest_sha256::text,
    durable.policy_revision,
    durable.canonical_intent_raw,
    durable.canonical_request_raw,
    root.current_witness_policy_sha256::text,
    root.principal_binding_sha256::text,
    manifest.https_authority,
    manifest.server_name,
    manifest.alpn,
    manifest.server_spki_sha256::text,
    manifest.server_ca_bundle_sha256::text,
    manifest.server_ca_generation,
    manifest.client_principal_id::text,
    manifest.client_certificate_spki_sha256::text,
    manifest.client_spki_mapping_generation,
    manifest.witness_namespace::text,
    manifest.witness_policy_sha256::text,
    manifest.prepare_path,
    manifest.finalize_path,
    manifest.resolve_path,
    manifest.manifest_raw,
    manifest.manifest_sha256::text;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(text, text, bigint),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text, text, text, text, bytea, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(text),
  w2cpay_finality_anchor_witness_intent_pg_v2._admission_authority_source_v2(text),
  w2cpay_finality_anchor_witness_intent_pg_v2._dispatch_authority_source_v2(text, text, text, text, text, text, text, text, text, bigint)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(text, text, text, text, bytea, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._admission_authority_source_v2(text)
TO w2cpay_fa_admission_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text, text, text, text)
TO w2cpay_fa_fence_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._dispatch_authority_source_v2(text, text, text, text, text, text, text, text, text, bigint)
TO w2cpay_fa_dispatch_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(text)
TO w2cpay_fa_workflow_owner;
