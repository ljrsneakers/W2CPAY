\set ON_ERROR_STOP on

CREATE EXTENSION pgcrypto WITH SCHEMA public;
BEGIN;
\ir ../../../internal/finalityauthoritysql/schema56_authority_identity_foundation_v1.sql
CREATE ROLE w2cpay_fa_admission_login NOLOGIN;
CREATE ROLE w2cpay_fa_fence_consumption_login NOLOGIN;
CREATE ROLE w2cpay_fa_exact_paid_workflow_login NOLOGIN;
\ir ../../../internal/finalityauthoritysql/schema56_intent_core_types_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_intent_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_intent_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_dispatch_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_dispatch_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_fence_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_admission_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_admission_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_fence_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_workflow_authority_relations_v1.sql
\ir ../../../internal/finalityauthoritysql/schema56_workflow_owner_entries_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_codec_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_authority_locator_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_history_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_allocation_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_outbox_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_hold_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_invoice_projection_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_receipt_v1.sql
\ir ../../../internal/finalityauthoritysql/schema57_v28_exact_paid_transaction_ack_v1.sql
COMMIT;

SELECT stage_sequence::text
  || '|' || status
  || '|' || invoice_version::text
  || '|' || pg_catalog.octet_length(preimage)::text
  || '|' || pg_catalog.encode(digest, 'hex')
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
  '018f1234-5678-7abc-8def-0123456789c1'::uuid,
  'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',
  '018f1234-5678-7abc-8def-0123456789c2'::uuid,
  1,
  NULL::uuid,
  NULL::text,
  '018f1234-5678-7abc-8def-0123456789c3'::uuid,
  '018f1234-5678-7abc-8def-0123456789c4'::uuid,
  '018f1234-5678-7abc-8def-0123456789c5'::uuid,
  '018f1234-5678-7abc-8def-0123456789c6'::uuid,
  'TRON',
  'USDT',
  'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  6::smallint,
  '1.000000000000000000',
  '1.000000000000000000',
  '0.000000000000000000',
  '0.000000000000000000',
  '1000000',
  '1000000',
  '0',
  '0',
  'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  pg_catalog.decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
  '018f1234-5678-7abc-8def-0123456789c7'::uuid,
  '1.000000000000000000',
  'TEST_AUTHORITY',
  '2023-11-14 23:13:20+00'::timestamp with time zone,
  'PENDING',
  'NONE',
  false,
  7,
  '2023-11-14 22:13:20+00'::timestamp with time zone,
  NULL::timestamp with time zone,
  NULL::timestamp with time zone,
  '2023-11-14 23:13:20+00'::timestamp with time zone,
  NULL::timestamp with time zone,
  NULL::timestamp with time zone,
  '2023-11-15 00:13:20+00'::timestamp with time zone,
  '2023-11-15 01:13:20+00'::timestamp with time zone,
  '2023-11-14 22:13:20+00'::timestamp with time zone,
  '2023-11-14 22:43:20+00'::timestamp with time zone
)
ORDER BY stage_sequence;

SELECT 'TRANSACTION_STATE|'
  || previous_match_status
  || '|' || allocated_match_status
  || '|' || amount_atomic
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_transaction_state_v1(
  '018f1234-5678-7abc-8def-0123456789d1'::uuid,
  '018f1234-5678-7abc-8def-0123456789d2'::uuid,
  pg_catalog.decode(pg_catalog.repeat('ab', 32), 'hex'),
  3,
  '1000000',
  'SUCCESS',
  'CONFIRMED',
  'SATISFIED',
  'UNMATCHED',
  '2026-08-21 12:34:56.123456+00'::timestamp with time zone
);

CREATE TEMPORARY TABLE exact_paid_receipt_fixture AS
SELECT *
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_receipt_v1(
  'root.finality.primary',
  pg_catalog.decode(pg_catalog.repeat('a', 64), 'hex'),
  'intent.v28.exact-paid',
  pg_catalog.decode(pg_catalog.repeat('b', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('c', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('4', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('d', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('e', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('f', 64), 'hex'),
  '28000000-0000-7000-8000-000000000601'::uuid,
  'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',
  pg_catalog.decode(pg_catalog.repeat('5', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('6', 64), 'hex'),
  7,
  '28000000-0000-7000-8000-000000000701'::uuid,
  pg_catalog.decode(pg_catalog.repeat('7', 64), 'hex'),
  '28000000-0000-7000-8000-000000000801'::uuid,
  pg_catalog.decode(pg_catalog.repeat('1', 64), 'hex'),
  '28000000-0000-7000-8000-000000000901'::uuid,
  pg_catalog.decode(pg_catalog.repeat('8', 64), 'hex'),
  '28000000-0000-7000-8000-000000000902'::uuid,
  pg_catalog.decode(pg_catalog.repeat('9', 64), 'hex'),
  '28000000-0000-7000-8000-000000000903'::uuid,
  pg_catalog.decode(pg_catalog.repeat('a', 64), 'hex'),
  '28000000-0000-7000-8000-000000001001'::uuid,
  'evt_28000000000070008000000000001001',
  pg_catalog.decode(pg_catalog.repeat('b', 64), 'hex'),
  '28000000-0000-7000-8000-000000001002'::uuid,
  'evt_28000000000070008000000000001002',
  pg_catalog.decode(pg_catalog.repeat('c', 64), 'hex'),
  '28000000-0000-7000-8000-000000001003'::uuid,
  'evt_28000000000070008000000000001003',
  pg_catalog.decode(pg_catalog.repeat('d', 64), 'hex'),
  pg_catalog.decode(pg_catalog.repeat('2', 64), 'hex'),
  '28000000-0000-7000-8000-000000001101'::uuid,
  'fack_' || pg_catalog.repeat('3', 64),
  pg_catalog.decode(pg_catalog.repeat('e', 64), 'hex'),
  'outbox.v28.exact-paid',
  pg_catalog.decode(pg_catalog.repeat('f', 64), 'hex'),
  '2026-08-21 12:34:56.123456+00'::timestamp with time zone
);

SELECT 'RECEIPT|'
  || pg_catalog.octet_length(receipt_raw)::text
  || '|' || pg_catalog.encode(receipt_sha256, 'hex')
FROM exact_paid_receipt_fixture;

ALTER TABLE exact_paid_receipt_fixture OWNER TO w2cpay_fa_workflow_owner;
SET ROLE w2cpay_fa_workflow_owner;

INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts (
  effect_id,
  business_root_id,
  intent_id,
  durable_intent_sha256,
  mutation_request_sha256,
  payload_sha256,
  record_sha256,
  stored_consumption_outcome_sha256,
  consumed_fence_sha256,
  target_aggregate_id,
  previous_aggregate_version,
  previous_aggregate_state_sha256,
  applied_aggregate_version,
  applied_aggregate_state_sha256,
  applied_at,
  receipt_raw,
  receipt_sha256
)
SELECT
  pg_catalog.repeat('a', 64),
  'root.finality.primary',
  'intent.v28.exact-paid',
  pg_catalog.repeat('b', 64),
  pg_catalog.repeat('c', 64),
  pg_catalog.repeat('4', 64),
  pg_catalog.repeat('d', 64),
  pg_catalog.repeat('e', 64),
  pg_catalog.repeat('f', 64),
  'invoice.v28.exact-paid',
  1,
  pg_catalog.repeat('1', 64),
  2,
  pg_catalog.repeat('2', 64),
  '2026-08-21 12:34:56.123456+00'::timestamp with time zone,
  receipt_raw,
  pg_catalog.encode(receipt_sha256, 'hex')
FROM exact_paid_receipt_fixture;

INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks (
  outbox_id,
  effect_id,
  receipt_sha256,
  acknowledged_at
)
SELECT
  projected.outbox_id,
  projected.effect_id,
  projected.receipt_sha256,
  projected.acknowledged_at
FROM exact_paid_receipt_fixture fixture
CROSS JOIN LATERAL
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_consumer_ack_v1(
    'outbox.v28.exact-paid',
    pg_catalog.decode(pg_catalog.repeat('a', 64), 'hex'),
    fixture.receipt_raw,
    '2026-08-21 12:34:56.123456+00'::timestamp with time zone
  ) projected;

SELECT 'ACK|'
  || outbox_id
  || '|' || effect_id
  || '|' || receipt_sha256
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks;

SELECT 'WORKFLOW_REPLAY|'
  || status
  || '|' || commit_required::text
  || '|' || pg_catalog.encode(public.digest(receipt_raw, 'sha256'), 'hex')
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._load_v28_exact_paid_replay_v1(
  'root.finality.primary',
  pg_catalog.repeat('a', 64)
);

DO $workflow_replay_refusals$
DECLARE missing_count bigint;
BEGIN
  SELECT pg_catalog.count(*) INTO missing_count
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._load_v28_exact_paid_replay_v1(
    'root.finality.primary',
    pg_catalog.repeat('9', 64)
  );
  IF missing_count <> 0 THEN
    RAISE EXCEPTION 'missing exact-paid replay returned a row';
  END IF;

  BEGIN
    PERFORM *
    FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._load_v28_exact_paid_replay_v1(
      'root.finality.other',
      pg_catalog.repeat('a', 64)
    );
    RAISE EXCEPTION 'cross-root exact-paid replay was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2301' THEN NULL;
  END;
END
$workflow_replay_refusals$;

DO $immutable_facts$
BEGIN
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
    SET acknowledged_at = acknowledged_at + INTERVAL '1 microsecond';
    RAISE EXCEPTION 'consumer ACK UPDATE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2302' THEN NULL;
  END;

  BEGIN
    TRUNCATE TABLE
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks;
    RAISE EXCEPTION 'workflow receipt TRUNCATE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2302' THEN NULL;
  END;

  BEGIN
    INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks (
      outbox_id,
      effect_id,
      receipt_sha256,
      acknowledged_at
    ) VALUES (
      'outbox.v28.mismatched',
      pg_catalog.repeat('b', 64),
      pg_catalog.repeat('9', 64),
      '2026-08-21 12:34:56.123456+00'::timestamp with time zone
    );
    RAISE EXCEPTION 'consumer ACK without exact receipt binding was accepted';
  EXCEPTION
    WHEN foreign_key_violation THEN NULL;
  END;
END
$immutable_facts$;

RESET ROLE;

SET ROLE w2cpay_fa_intent_owner;

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
  server_ca_generation,
  server_ca_bundle_sha256
) VALUES (
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  )
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
  manifest_sha256,
  manifest_raw,
  https_authority,
  server_name,
  alpn,
  server_spki_sha256,
  server_ca_bundle_sha256,
  server_ca_generation,
  client_principal_id,
  client_certificate_spki_sha256,
  client_spki_mapping_generation,
  witness_namespace,
  witness_policy_sha256,
  prepare_path,
  finalize_path,
  resolve_path
) VALUES (
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0102', 'hex')
  ),
  pg_catalog.decode('0102', 'hex'),
  'witness.example:443',
  'witness.example',
  'http/1.1',
  pg_catalog.repeat('2', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  1,
  'principal.schema56',
  pg_catalog.repeat('3', 64),
  1,
  'namespace.schema56',
  pg_catalog.repeat('4', 64),
  '/v2/prepare',
  '/v2/finalize',
  '/v2/idempotency-results/resolve'
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (
  principal_id,
  state_namespace,
  principal_binding_sha256,
  principal_authorization_generation,
  allowed_operation,
  current_policy_revision,
  current_witness_policy_sha256,
  endpoint_manifest_sha256
) VALUES (
  'principal.schema56',
  'namespace.schema56',
  pg_catalog.repeat('5', 64),
  1,
  'prepare',
  1,
  pg_catalog.repeat('4', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0102', 'hex')
  )
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (
  effect_id,
  intent_id,
  principal_id,
  idempotency_key,
  state_namespace,
  operation,
  mutation_request_sha256,
  canonical_request_raw,
  policy_revision,
  endpoint_manifest_sha256,
  effect_payload_operation_id,
  effect_payload_target_aggregate_id,
  effect_payload_expected_aggregate_version,
  effect_payload_expected_aggregate_state_sha256,
  effect_payload_next_aggregate_version,
  effect_payload_next_aggregate_state_sha256
) VALUES (
  pg_catalog.repeat('a', 64),
  'intent.schema56',
  'principal.schema56',
  'idempotency.schema56',
  'namespace.schema56',
  'prepare',
  pg_catalog.encode(
    public.digest(
      pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.convert_to('prepare', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.decode('0506', 'hex'),
      'sha256'
    ),
    'hex'
  ),
  pg_catalog.decode('0506', 'hex'),
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0102', 'hex')
  ),
  'operation.schema56',
  'aggregate.schema56',
  1,
  pg_catalog.repeat('6', 64),
  2,
  pg_catalog.repeat('7', 64)
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
  intent_id,
  effect_id,
  principal_id,
  state_namespace,
  operation,
  idempotency_key,
  mutation_request_sha256,
  canonical_request_raw,
  endpoint_manifest_sha256,
  policy_revision,
  phase,
  canonical_intent_sha256,
  canonical_intent_raw
) VALUES (
  'intent.schema56',
  pg_catalog.repeat('a', 64),
  'principal.schema56',
  'namespace.schema56',
  'prepare',
  'idempotency.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare',
    pg_catalog.decode('0506', 'hex')
  ),
  pg_catalog.decode('0506', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0102', 'hex')
  ),
  1,
  'RESOLVE_ONLY',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0708', 'hex')
  ),
  pg_catalog.decode('0708', 'hex')
);

DO $intent_authority_guards$
BEGIN
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    SET observed_record_raw = pg_catalog.decode('090a', 'hex'),
        observed_record_sha256 =
          w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
            pg_catalog.decode('090a', 'hex')
          );
    RAISE EXCEPTION 'unprotected durable Record pin was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2202' THEN NULL;
  END;

  BEGIN
    UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
    SET current_policy_revision = 3;
    RAISE EXCEPTION 'policy revision skip was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2002' THEN NULL;
  END;

  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  SET current_policy_revision = 2;

  BEGIN
    UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    SET policy_revision = 2,
        active = false;
    RAISE EXCEPTION 'direct effect revocation was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2002' THEN NULL;
  END;

  PERFORM pg_catalog.set_config(
    'w2cpay.witness_intent_pg_v2_effect_update',
    'on',
    true
  );
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  SET policy_revision = 2,
      active = false;

  BEGIN
    DELETE FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents;
    RAISE EXCEPTION 'durable intent DELETE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2202' THEN NULL;
  END;

END
$intent_authority_guards$;

RESET ROLE;

SET ROLE w2cpay_fa_admission_owner;

WITH first_pin AS MATERIALIZED (
  SELECT w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
    'intent.schema56',
    pg_catalog.repeat('a', 64),
    'principal.schema56',
    'idempotency.schema56',
    pg_catalog.decode('090a', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('090a', 'hex')
    )
  ) AS disposition
), exact_replay AS MATERIALIZED (
  SELECT w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
    'intent.schema56',
    pg_catalog.repeat('a', 64),
    'principal.schema56',
    'idempotency.schema56',
    pg_catalog.decode('090a', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('090a', 'hex')
    )
  ) AS disposition
  FROM first_pin
)
SELECT 'INTENT_ENTRY|'
  || first_pin.disposition
  || '|' || exact_replay.disposition
FROM first_pin
CROSS JOIN exact_replay;

RESET ROLE;
SET ROLE w2cpay_fa_intent_owner;

SELECT 'INTENT_AUTHORITY|'
  || current_policy_revision::text
  || '|' || effect.active::text
  || '|' || pg_catalog.octet_length(intent.observed_record_raw)::text
FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations effect
  USING (principal_id)
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents intent
  USING (effect_id);

RESET ROLE;
SET ROLE w2cpay_fa_dispatch_owner;

INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
  server_ca_generation,
  server_ca_bundle_sha256,
  canonical_server_ca_bundle_raw
) VALUES (
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  pg_catalog.decode('0d0e', 'hex')
);

INSERT INTO
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id,
  mapping_generation,
  client_certificate_spki_sha256,
  client_certificate_chain_der,
  credential_locator
) VALUES (
  'principal.schema56',
  1,
  pg_catalog.repeat('3', 64),
  ARRAY[pg_catalog.decode('0f10', 'hex')]::bytea[],
  'credential.schema56.g1'
);

INSERT INTO
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id,
  mapping_generation,
  client_certificate_spki_sha256
) VALUES (
  'principal.schema56',
  1,
  pg_catalog.repeat('3', 64)
);

DO $dispatch_authority_guards$
BEGIN
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
    SET canonical_server_ca_bundle_raw = pg_catalog.decode('1112', 'hex');
    RAISE EXCEPTION 'server CA material UPDATE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2002' THEN NULL;
  END;

  BEGIN
    UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
    SET mapping_generation = 2,
        client_certificate_spki_sha256 = pg_catalog.repeat('8', 64);
    RAISE EXCEPTION 'direct current client mapping rotation was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2302' THEN NULL;
  END;

  INSERT INTO
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
    principal_id,
    mapping_generation,
    client_certificate_spki_sha256,
    client_certificate_chain_der,
    credential_locator
  ) VALUES (
    'principal.schema56',
    2,
    pg_catalog.repeat('8', 64),
    ARRAY[pg_catalog.decode('1314', 'hex')]::bytea[],
    'credential.schema56.g2'
  );

  PERFORM pg_catalog.set_config(
    'w2cpay.witness_credential_rotation_pg_v2',
    'on',
    true
  );
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  SET mapping_generation = 2,
      client_certificate_spki_sha256 = pg_catalog.repeat('8', 64);

  BEGIN
    DELETE FROM
      w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings;
    RAISE EXCEPTION 'current client mapping DELETE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2302' THEN NULL;
  END;

  BEGIN
    TRUNCATE TABLE
      w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings;
    RAISE EXCEPTION 'current client mapping TRUNCATE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2002' THEN NULL;
  END;
END
$dispatch_authority_guards$;

SELECT 'DISPATCH_AUTHORITY|'
  || mapping.mapping_generation::text
  || '|' || mapping.active::text
  || '|' || material_counts.materials::text
  || '|' || credential_counts.credentials::text
FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings mapping
CROSS JOIN (
  SELECT pg_catalog.count(*) AS materials
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
) material_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS credentials
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
) credential_counts;

RESET ROLE;

SET ROLE w2cpay_fa_fence_owner;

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
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1516', 'hex')
  ),
  pg_catalog.decode('1516', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1718', 'hex')
  ),
  pg_catalog.decode('1718', 'hex'),
  'ARMED',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0708', 'hex')
  ),
  'intent.schema56',
  pg_catalog.repeat('a', 64),
  'principal.schema56',
  'namespace.schema56',
  'prepare',
  'idempotency.schema56',
  pg_catalog.encode(
    public.digest(
      pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.convert_to('prepare', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.decode('0506', 'hex'),
      'sha256'
    ),
    'hex'
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0102', 'hex')
  ),
  2,
  pg_catalog.repeat('4', 64),
  pg_catalog.repeat('5', 64),
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  2,
  pg_catalog.repeat('8', 64)
);

DO $fence_authority_guards$
BEGIN
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
    SET phase = 'CONSUMED',
        consumed_fence_raw = pg_catalog.decode('191a', 'hex'),
        consumed_fence_sha256 =
          w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
            pg_catalog.decode('191a', 'hex')
          ),
        consumed_record_sha256 = pg_catalog.repeat('9', 64),
        stored_consumption_outcome_sha256 = pg_catalog.repeat('b', 64),
        consumed_at = '2026-08-26 00:00:00+00'::timestamp with time zone;
    RAISE EXCEPTION 'unprotected fence consumption was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2102' THEN NULL;
  END;

  PERFORM pg_catalog.set_config(
    'w2cpay.witness_dispatch_fence_pg_v2_consume',
    'on',
    true
  );
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  SET phase = 'CONSUMED',
      consumed_fence_raw = pg_catalog.decode('191a', 'hex'),
      consumed_fence_sha256 =
        w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
          pg_catalog.decode('191a', 'hex')
        ),
      consumed_record_sha256 = pg_catalog.repeat('9', 64),
      stored_consumption_outcome_sha256 = pg_catalog.repeat('b', 64),
      consumed_at = '2026-08-26 00:00:00+00'::timestamp with time zone;

  BEGIN
    DELETE FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
    RAISE EXCEPTION 'dispatch fence DELETE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2102' THEN NULL;
  END;

  BEGIN
    TRUNCATE TABLE
      w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;
    RAISE EXCEPTION 'dispatch fence TRUNCATE was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2102' THEN NULL;
  END;
END
$fence_authority_guards$;

SELECT 'FENCE_AUTHORITY|'
  || phase
  || '|' || pg_catalog.octet_length(consumed_fence_raw)::text
FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences;

RESET ROLE;

SET ROLE w2cpay_fa_admission_owner;

INSERT INTO
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
) VALUES (
  pg_catalog.repeat('a', 64),
  'intent.schema56',
  'outbox.schema56',
  pg_catalog.decode('1f20', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1f20', 'hex')
  )
);

INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
  intent_id,
  durable_intent_sha256,
  locked_intent_sha256,
  effect_id,
  principal_id,
  state_namespace,
  operation,
  idempotency_key,
  mutation_request_sha256,
  endpoint_policy_sha256,
  policy_revision,
  record_raw,
  record_sha256,
  verified_at,
  valid_through,
  admitted_at,
  outcome_sha256
) VALUES (
  'intent.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0708', 'hex')
  ),
  pg_catalog.repeat('c', 64),
  pg_catalog.repeat('a', 64),
  'principal.schema56',
  'namespace.schema56',
  'prepare',
  'idempotency.schema56',
  pg_catalog.encode(
    public.digest(
      pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.convert_to('prepare', 'UTF8')
      || pg_catalog.decode('00', 'hex')
      || pg_catalog.decode('0506', 'hex'),
      'sha256'
    ),
    'hex'
  ),
  pg_catalog.repeat('4', 64),
  2,
  pg_catalog.decode('090a', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('090a', 'hex')
  ),
  '2026-08-26 00:00:00+00'::timestamp with time zone,
  '2026-08-26 01:00:00+00'::timestamp with time zone,
  '2026-08-26 00:01:00+00'::timestamp with time zone,
  pg_catalog.repeat('b', 64)
);

INSERT INTO
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
  effect_id,
  intent_id,
  record_sha256,
  outcome_sha256
) VALUES (
  pg_catalog.repeat('a', 64),
  'intent.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('090a', 'hex')
  ),
  pg_catalog.repeat('b', 64)
);

INSERT INTO
w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
  intent_id,
  state_namespace,
  before_state_raw,
  before_state_sha256,
  after_state_raw,
  after_state_sha256,
  record_sha256
) VALUES (
  'intent.schema56',
  'namespace.schema56',
  pg_catalog.decode('1b1c', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1b1c', 'hex')
  ),
  pg_catalog.decode('1d1e', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1d1e', 'hex')
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('090a', 'hex')
  )
);

INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
  outbox_id,
  intent_id,
  effect_id,
  record_sha256,
  policy_revision,
  before_state_sha256,
  after_state_sha256,
  payload_raw,
  payload_sha256
) VALUES (
  'outbox.schema56',
  'intent.schema56',
  pg_catalog.repeat('a', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('090a', 'hex')
  ),
  2,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1b1c', 'hex')
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1d1e', 'hex')
  ),
  pg_catalog.decode('1f20', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('1f20', 'hex')
  )
);

DO $admission_authority_guards$
BEGIN
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    SET policy_revision = 3;
    RAISE EXCEPTION 'consumer outbox UPDATE was accepted';
  EXCEPTION
    WHEN SQLSTATE '55000' THEN NULL;
  END;

  BEGIN
    INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
      effect_id,
      intent_id,
      record_sha256,
      outcome_sha256
    ) VALUES (
      pg_catalog.repeat('d', 64),
      'intent.mismatched',
      pg_catalog.repeat('e', 64),
      pg_catalog.repeat('f', 64)
    );
    RAISE EXCEPTION 'mismatched consumption tombstone was accepted';
  EXCEPTION
    WHEN foreign_key_violation THEN NULL;
  END;

  BEGIN
    TRUNCATE TABLE
      w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,
      w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,
      w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,
      w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,
      w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities;
    RAISE EXCEPTION 'authoritative consumption TRUNCATE was accepted';
  EXCEPTION
    WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$admission_authority_guards$;

SELECT 'ADMISSION_AUTHORITY|'
  || journal_counts.journals::text
  || '|' || tombstone_counts.tombstones::text
  || '|' || transition_counts.transitions::text
  || '|' || outbox_counts.outbox_rows::text
  || '|' || authority_counts.authorities::text
FROM (
  SELECT pg_catalog.count(*) AS journals
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
) journal_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS tombstones
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
) tombstone_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS transitions
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
) transition_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS outbox_rows
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
) outbox_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS authorities
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
) authority_counts;

RESET ROLE;
SET ROLE w2cpay_fa_intent_owner;

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
  manifest_sha256,
  manifest_raw,
  https_authority,
  server_name,
  alpn,
  server_spki_sha256,
  server_ca_bundle_sha256,
  server_ca_generation,
  client_principal_id,
  client_certificate_spki_sha256,
  client_spki_mapping_generation,
  witness_namespace,
  witness_policy_sha256,
  prepare_path,
  finalize_path,
  resolve_path
) VALUES (
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2122', 'hex')
  ),
  pg_catalog.decode('2122', 'hex'),
  'writer.example:443',
  'writer.example',
  'http/1.1',
  pg_catalog.repeat('2', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  1,
  'principal.writer.schema56',
  pg_catalog.repeat('3', 64),
  1,
  'namespace.writer.schema56',
  pg_catalog.repeat('f', 64),
  '/v2/prepare',
  '/v2/finalize',
  '/v2/idempotency-results/resolve'
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (
  principal_id,
  state_namespace,
  principal_binding_sha256,
  principal_authorization_generation,
  allowed_operation,
  current_policy_revision,
  current_witness_policy_sha256,
  endpoint_manifest_sha256
) VALUES (
  'principal.writer.schema56',
  'namespace.writer.schema56',
  pg_catalog.repeat('9', 64),
  1,
  'prepare',
  1,
  pg_catalog.repeat('f', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2122', 'hex')
  )
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (
  effect_id,
  intent_id,
  principal_id,
  idempotency_key,
  state_namespace,
  operation,
  mutation_request_sha256,
  canonical_request_raw,
  policy_revision,
  endpoint_manifest_sha256,
  effect_payload_operation_id,
  effect_payload_target_aggregate_id,
  effect_payload_expected_aggregate_version,
  effect_payload_expected_aggregate_state_sha256,
  effect_payload_next_aggregate_version,
  effect_payload_next_aggregate_state_sha256
) VALUES (
  pg_catalog.repeat('d', 64),
  'intent.writer.schema56',
  'principal.writer.schema56',
  'idempotency.writer.schema56',
  'namespace.writer.schema56',
  'prepare',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare',
    pg_catalog.decode('2324', 'hex')
  ),
  pg_catalog.decode('2324', 'hex'),
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2122', 'hex')
  ),
  'operation.writer.schema56',
  'aggregate.writer.schema56',
  1,
  pg_catalog.repeat('6', 64),
  2,
  pg_catalog.repeat('7', 64)
);

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
  intent_id,
  effect_id,
  principal_id,
  state_namespace,
  operation,
  idempotency_key,
  mutation_request_sha256,
  canonical_request_raw,
  endpoint_manifest_sha256,
  policy_revision,
  phase,
  canonical_intent_sha256,
  canonical_intent_raw
) VALUES (
  'intent.writer.schema56',
  pg_catalog.repeat('d', 64),
  'principal.writer.schema56',
  'namespace.writer.schema56',
  'prepare',
  'idempotency.writer.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare',
    pg_catalog.decode('2324', 'hex')
  ),
  pg_catalog.decode('2324', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2122', 'hex')
  ),
  1,
  'RESOLVE_ONLY',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2526', 'hex')
  ),
  pg_catalog.decode('2526', 'hex')
);

RESET ROLE;
SET ROLE w2cpay_fa_admission_owner;

SELECT w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
  'intent.writer.schema56',
  pg_catalog.repeat('d', 64),
  'principal.writer.schema56',
  'idempotency.writer.schema56',
  pg_catalog.decode('2728', 'hex'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('2728', 'hex')
  )
);

WITH protected_inputs AS MATERIALIZED (
  SELECT
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2526', 'hex')
    ) AS durable_sha,
    pg_catalog.encode(
      public.digest(
        pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
        || pg_catalog.decode('00', 'hex')
        || pg_catalog.convert_to('prepare', 'UTF8')
        || pg_catalog.decode('00', 'hex')
        || pg_catalog.decode('2324', 'hex'),
        'sha256'
      ),
      'hex'
    ) AS mutation_sha
), protected_documents AS MATERIALIZED (
  SELECT
    pg_catalog.convert_to(
      '{"schema":"w2cpay.finality-anchor-witness-workflow-effect.v2"'
      || ',"business_root_id":"root.finality.primary"'
      || ',"effect_id":' || pg_catalog.to_json(pg_catalog.repeat('d', 64))::text
      || ',"intent_id":"intent.writer.schema56"'
      || ',"durable_intent_sha256":' || pg_catalog.to_json(durable_sha)::text
      || ',"mutation_request_sha256":' || pg_catalog.to_json(mutation_sha)::text
      || ',"operation_id":"operation.writer.schema56"'
      || ',"operation_kind":"advance-finality-journal"'
      || ',"target_aggregate_id":"aggregate.writer.schema56"'
      || ',"expected_aggregate_version":1'
      || ',"expected_aggregate_state_sha256":' ||
        pg_catalog.to_json(pg_catalog.repeat('6', 64))::text
      || ',"next_aggregate_version":2'
      || ',"next_aggregate_state_sha256":' ||
        pg_catalog.to_json(pg_catalog.repeat('7', 64))::text
      || '}',
      'UTF8'
    ) AS effect_raw,
    pg_catalog.int4send(pg_catalog.octet_length(locator_domain)) || locator_domain
      || pg_catalog.int4send(pg_catalog.octet_length(locator_intent)) || locator_intent
      || pg_catalog.int4send(16) || pg_catalog.uuid_send(
        '28000000-0000-7000-8000-000000000601'::uuid
      )
      || pg_catalog.int4send(8) || pg_catalog.int8send(7) AS locator_raw
  FROM protected_inputs
  CROSS JOIN LATERAL (
    SELECT
      pg_catalog.convert_to(
        'W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1',
        'UTF8'
      ) || pg_catalog.decode('00', 'hex') AS locator_domain,
      pg_catalog.convert_to('intent.writer.schema56', 'UTF8') AS locator_intent
  ) locator_fields
), protected_envelope AS MATERIALIZED (
  SELECT
    pg_catalog.int4send(pg_catalog.octet_length(envelope_domain)) || envelope_domain
      || pg_catalog.int4send(pg_catalog.octet_length(effect_raw)) || effect_raw
      || pg_catalog.int4send(pg_catalog.octet_length(locator_raw)) || locator_raw
      AS envelope_raw
  FROM protected_documents
  CROSS JOIN LATERAL (
    SELECT pg_catalog.convert_to(
      'W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1',
      'UTF8'
    ) || pg_catalog.decode('00', 'hex') AS envelope_domain
  ) envelope_fields
)
INSERT INTO
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
)
SELECT
  pg_catalog.repeat('d', 64),
  'intent.writer.schema56',
  'outbox.writer.schema56',
  envelope_raw,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(envelope_raw)
FROM protected_envelope;

DO $admission_owner_entry_golden$
DECLARE verified timestamp with time zone := pg_catalog.clock_timestamp();
DECLARE valid_through timestamp with time zone := verified + interval '1 hour';
DECLARE mutation_sha text := pg_catalog.encode(
  public.digest(
    pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || pg_catalog.convert_to('prepare', 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || pg_catalog.decode('2324', 'hex'),
    'sha256'
  ),
  'hex'
);
DECLARE first_admitted timestamp with time zone;
DECLARE first_outcome text;
DECLARE replay_admitted timestamp with time zone;
DECLARE replay_outcome text;
BEGIN
  SELECT admitted_at, outcome_sha256
  INTO STRICT first_admitted, first_outcome
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    'intent.writer.schema56',
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2526', 'hex')
    ),
    pg_catalog.repeat('e', 64),
    pg_catalog.repeat('d', 64),
    'principal.writer.schema56',
    'namespace.writer.schema56',
    'prepare',
    'idempotency.writer.schema56',
    mutation_sha,
    pg_catalog.repeat('f', 64),
    1,
    pg_catalog.decode('2728', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2728', 'hex')
    ),
    pg_catalog.decode('292a', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('292a', 'hex')
    ),
    pg_catalog.decode('2b2c', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2b2c', 'hex')
    ),
    verified,
    valid_through
  );

  SELECT admitted_at, outcome_sha256
  INTO STRICT replay_admitted, replay_outcome
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    'intent.writer.schema56',
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2526', 'hex')
    ),
    pg_catalog.repeat('e', 64),
    pg_catalog.repeat('d', 64),
    'principal.writer.schema56',
    'namespace.writer.schema56',
    'prepare',
    'idempotency.writer.schema56',
    mutation_sha,
    pg_catalog.repeat('f', 64),
    1,
    pg_catalog.decode('2728', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2728', 'hex')
    ),
    pg_catalog.decode('292a', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('292a', 'hex')
    ),
    pg_catalog.decode('2b2c', 'hex'),
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode('2b2c', 'hex')
    ),
    verified,
    valid_through
  );
  IF first_admitted IS DISTINCT FROM replay_admitted
     OR first_outcome IS DISTINCT FROM replay_outcome THEN
    RAISE EXCEPTION 'exact Admission replay changed the stored result';
  END IF;

  BEGIN
    PERFORM *
    FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
      'intent.writer.schema56',
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode('2526', 'hex')
      ),
      pg_catalog.repeat('e', 64),
      pg_catalog.repeat('d', 64),
      'principal.writer.schema56',
      'namespace.writer.schema56',
      'prepare',
      'idempotency.writer.schema56',
      mutation_sha,
      pg_catalog.repeat('f', 64),
      1,
      pg_catalog.decode('2728', 'hex'),
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode('2728', 'hex')
      ),
      pg_catalog.decode('292a', 'hex'),
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode('292a', 'hex')
      ),
      pg_catalog.decode('2f30', 'hex'),
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode('2f30', 'hex')
      ),
      verified,
      valid_through
    );
    RAISE EXCEPTION 'conflicting Admission replay was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2201' THEN NULL;
  END;
END
$admission_owner_entry_golden$;

RESET ROLE;
SET ROLE w2cpay_fa_dispatch_owner;

INSERT INTO
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id,
  mapping_generation,
  client_certificate_spki_sha256,
  client_certificate_chain_der,
  credential_locator
) VALUES (
  'principal.writer.schema56',
  1,
  pg_catalog.repeat('3', 64),
  ARRAY[pg_catalog.decode('3536', 'hex')]::bytea[],
  'credential.writer.schema56.g1'
);

INSERT INTO
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id,
  mapping_generation,
  client_certificate_spki_sha256
) VALUES (
  'principal.writer.schema56',
  1,
  pg_catalog.repeat('3', 64)
);

RESET ROLE;
SET ROLE w2cpay_fa_fence_owner;

DO $armed_fence_owner_entry_golden$
DECLARE durable_sha text := pg_catalog.encode(
  public.digest(pg_catalog.decode('2526', 'hex'), 'sha256'), 'hex'
);
DECLARE manifest_sha text := pg_catalog.encode(
  public.digest(pg_catalog.decode('2122', 'hex'), 'sha256'), 'hex'
);
DECLARE mutation_sha text := pg_catalog.encode(
  public.digest(
    pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || pg_catalog.convert_to('prepare', 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || pg_catalog.decode('2324', 'hex'),
    'sha256'
  ),
  'hex'
);
DECLARE spec_raw bytea;
DECLARE armed_raw bytea;
DECLARE spec_sha text;
DECLARE armed_sha text;
DECLARE first_disposition text;
DECLARE replay_disposition text;
BEGIN
  spec_raw := pg_catalog.convert_to(
    '{"schema":"w2cpay.finality-anchor-witness-dispatch-fence-spec.v2"'
    || ',"durable_intent_sha256":' || pg_catalog.to_json(durable_sha)::text
    || ',"intent_id":"intent.writer.schema56"'
    || ',"effect_id":' || pg_catalog.to_json(pg_catalog.repeat('d', 64))::text
    || ',"principal_id":"principal.writer.schema56"'
    || ',"witness_namespace":"namespace.writer.schema56"'
    || ',"operation":"prepare"'
    || ',"idempotency_key":"idempotency.writer.schema56"'
    || ',"mutation_request_sha256":' || pg_catalog.to_json(mutation_sha)::text
    || ',"witness_endpoint_manifest_sha256":'
    || pg_catalog.to_json(manifest_sha)::text
    || ',"witness_policy_revision":1}',
    'UTF8'
  );
  armed_raw := pg_catalog.convert_to(
    pg_catalog.replace(
      pg_catalog.rtrim(pg_catalog.convert_from(spec_raw, 'UTF8'), '}'),
      'dispatch-fence-spec.v2',
      'dispatch-fence-identity.v2'
    )
    || ',"current_witness_policy_sha256":'
    || pg_catalog.to_json(pg_catalog.repeat('f', 64))::text
    || '}',
    'UTF8'
  );
  spec_sha := pg_catalog.encode(public.digest(spec_raw, 'sha256'), 'hex');
  armed_sha := pg_catalog.encode(public.digest(armed_raw, 'sha256'), 'hex');

  SELECT disposition INTO STRICT first_disposition
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._insert_or_load_armed_fence_v2(
    durable_sha, 'intent.writer.schema56', pg_catalog.repeat('d', 64),
    'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
    'idempotency.writer.schema56', mutation_sha, manifest_sha, 1,
    pg_catalog.repeat('f', 64), spec_raw, spec_sha, armed_raw, armed_sha
  );
  SELECT disposition INTO STRICT replay_disposition
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._insert_or_load_armed_fence_v2(
    durable_sha, 'intent.writer.schema56', pg_catalog.repeat('d', 64),
    'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
    'idempotency.writer.schema56', mutation_sha, manifest_sha, 1,
    pg_catalog.repeat('f', 64), spec_raw, spec_sha, armed_raw, armed_sha
  );
  IF first_disposition IS DISTINCT FROM 'NEW_ARMED'
     OR replay_disposition IS DISTINCT FROM 'EXISTING_ARMED' THEN
    RAISE EXCEPTION 'Fence arm disposition drifted';
  END IF;
  BEGIN
    PERFORM *
    FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._insert_or_load_armed_fence_v2(
      durable_sha, 'intent.writer.schema56', pg_catalog.repeat('d', 64),
      'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
      'idempotency.writer.schema56', mutation_sha, manifest_sha, 1,
      pg_catalog.repeat('f', 64), spec_raw || pg_catalog.decode('20', 'hex'),
      pg_catalog.encode(
        public.digest(spec_raw || pg_catalog.decode('20', 'hex'), 'sha256'), 'hex'
      ), armed_raw, armed_sha
    );
    RAISE EXCEPTION 'conflicting Fence arm replay was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2101' THEN NULL;
  END;
END
$armed_fence_owner_entry_golden$;

SELECT 'ARM_ENTRY|NEW_ARMED|EXISTING_ARMED|P2101';

RESET ROLE;
SET ROLE w2cpay_fa_dispatch_owner;

DO $dispatch_owner_entry_conflict$
BEGIN
  BEGIN
    PERFORM *
    FROM
      w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(
        pg_catalog.encode(
          public.digest(pg_catalog.decode('2526', 'hex'), 'sha256'),
          'hex'
        ),
        'intent.writer.schema56',
        pg_catalog.repeat('d', 64),
        'principal.writer.schema56',
        'namespace.writer.schema56',
        'prepare',
        'idempotency.writer.schema56',
        pg_catalog.encode(
          public.digest(
            pg_catalog.convert_to(
              'W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2',
              'UTF8'
            )
            || pg_catalog.decode('00', 'hex')
            || pg_catalog.convert_to('prepare', 'UTF8')
            || pg_catalog.decode('00', 'hex')
            || pg_catalog.decode('2324', 'hex'),
            'sha256'
          ),
          'hex'
        ),
        pg_catalog.encode(
          public.digest(pg_catalog.decode('2122', 'hex'), 'sha256'),
          'hex'
        ),
        2
      );
    RAISE EXCEPTION 'conflicting Dispatch endpoint selector was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2001' THEN NULL;
  END;
END
$dispatch_owner_entry_conflict$;

SELECT 'DISPATCH_ENTRY|'
  || endpoint.https_authority
  || '|' || endpoint.mapping_generation::text
  || '|' || endpoint.credential_locator
  || '|' || pg_catalog.cardinality(endpoint.client_certificate_chain_der)::text
  || '|' || pg_catalog.octet_length(
    endpoint.canonical_server_ca_bundle_raw
  )::text
  || '|P2001'
FROM
  w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(
    pg_catalog.encode(
      public.digest(pg_catalog.decode('2526', 'hex'), 'sha256'),
      'hex'
    ),
    'intent.writer.schema56',
    pg_catalog.repeat('d', 64),
    'principal.writer.schema56',
    'namespace.writer.schema56',
    'prepare',
    'idempotency.writer.schema56',
    pg_catalog.encode(
      public.digest(
        pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
        || pg_catalog.decode('00', 'hex')
        || pg_catalog.convert_to('prepare', 'UTF8')
        || pg_catalog.decode('00', 'hex')
        || pg_catalog.decode('2324', 'hex'),
        'sha256'
      ),
      'hex'
    ),
    pg_catalog.encode(
      public.digest(pg_catalog.decode('2122', 'hex'), 'sha256'),
      'hex'
    ),
    1
  ) AS endpoint;

RESET ROLE;
SET ROLE w2cpay_fa_fence_owner;

DO $fence_owner_entry_golden$
DECLARE stored record;
DECLARE fence record;
DECLARE consumed_raw bytea;
DECLARE consumed_sha text;
DECLARE first_result bytea;
DECLARE replay_result bytea;
BEGIN
  SELECT * INTO STRICT stored
  FROM
    w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(
      pg_catalog.repeat('d', 64)
    );
  SELECT * INTO STRICT fence
  FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(
      pg_catalog.repeat('d', 64)
    );
  consumed_raw := pg_catalog.convert_to(
    '{"schema":'
    || pg_catalog.to_json(
      'w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2'::text
    )::text
    || ',"fence_identity_sha256":'
    || pg_catalog.to_json(fence.armed_fence_sha256)::text
    || ',"record_sha256":'
    || pg_catalog.to_json(stored.journal_record_sha256)::text
    || ',"stored_consumption_outcome_sha256":'
    || pg_catalog.to_json(stored.journal_outcome_sha256)::text
    || '}',
    'UTF8'
  );
  consumed_sha := pg_catalog.encode(public.digest(consumed_raw, 'sha256'), 'hex');

  first_result :=
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
      stored.journal_intent_id,
      stored.journal_durable_intent_sha256,
      stored.journal_locked_intent_sha256,
      stored.journal_effect_id,
      stored.journal_principal_id,
      stored.journal_state_namespace,
      stored.journal_operation,
      stored.journal_idempotency_key,
      stored.journal_mutation_request_sha256,
      stored.journal_endpoint_policy_sha256,
      stored.journal_policy_revision,
      stored.journal_record_sha256,
      stored.journal_outcome_sha256,
      consumed_raw,
      consumed_sha
    );
  replay_result :=
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
      stored.journal_intent_id,
      stored.journal_durable_intent_sha256,
      stored.journal_locked_intent_sha256,
      stored.journal_effect_id,
      stored.journal_principal_id,
      stored.journal_state_namespace,
      stored.journal_operation,
      stored.journal_idempotency_key,
      stored.journal_mutation_request_sha256,
      stored.journal_endpoint_policy_sha256,
      stored.journal_policy_revision,
      stored.journal_record_sha256,
      stored.journal_outcome_sha256,
      consumed_raw,
      consumed_sha
    );
  IF first_result IS DISTINCT FROM consumed_raw
     OR replay_result IS DISTINCT FROM consumed_raw THEN
    RAISE EXCEPTION 'exact Fence replay changed the consumed document';
  END IF;

  BEGIN
    PERFORM
      w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
        stored.journal_intent_id,
        stored.journal_durable_intent_sha256,
        stored.journal_locked_intent_sha256,
        stored.journal_effect_id,
        stored.journal_principal_id,
        stored.journal_state_namespace,
        stored.journal_operation,
        stored.journal_idempotency_key,
        stored.journal_mutation_request_sha256,
        stored.journal_endpoint_policy_sha256,
        stored.journal_policy_revision,
        stored.journal_record_sha256,
        stored.journal_outcome_sha256,
        consumed_raw || pg_catalog.decode('20', 'hex'),
        pg_catalog.encode(
          public.digest(consumed_raw || pg_catalog.decode('20', 'hex'), 'sha256'),
          'hex'
        )
      );
    RAISE EXCEPTION 'conflicting Fence replay was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2101' THEN NULL;
  END;
END
$fence_owner_entry_golden$;

SELECT 'FENCE_ENTRY|'
  || source.phase
  || '|EXACT_REPLAY|P2101|'
  || pg_catalog.count(*)::text
FROM
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._v28_exact_paid_fence_source_v1(
    pg_catalog.repeat('d', 64)
  ) AS source
GROUP BY source.phase;

RESET ROLE;
SET ROLE w2cpay_fa_admission_owner;

WITH stored AS MATERIALIZED (
  SELECT *
  FROM
    w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(
      pg_catalog.repeat('d', 64)
    )
), carrier AS MATERIALIZED (
  SELECT *
  FROM
    w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(
      pg_catalog.repeat('d', 64)
    )
), loaded AS MATERIALIZED (
  SELECT loaded.*
  FROM stored
  CROSS JOIN LATERAL
    w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
      'intent.writer.schema56',
      stored.journal_durable_intent_sha256,
      stored.journal_locked_intent_sha256,
      pg_catalog.repeat('d', 64),
      'principal.writer.schema56',
      'namespace.writer.schema56',
      'prepare',
      'idempotency.writer.schema56',
      stored.journal_mutation_request_sha256,
      pg_catalog.repeat('f', 64),
      1,
      stored.journal_record_sha256,
      stored.journal_outcome_sha256
    ) AS loaded
)
SELECT 'ADMISSION_ENTRY|EXACT_REPLAY|P2201|'
  || (SELECT pg_catalog.count(*) FROM stored)::text
  || '|' || (SELECT pg_catalog.count(*) FROM carrier)::text
  || '|' || (SELECT pg_catalog.count(*) FROM loaded)::text;

RESET ROLE;

RESET ROLE;

SET ROLE w2cpay_fa_workflow_owner;

SELECT 'INTENT_OWNER_SOURCE|'
  || effect_id
  || '|' || durable_intent_id
  || '|' || effect_active::text
  || '|' || pg_catalog.octet_length(durable_canonical_intent_raw)::text
FROM w2cpay_finality_anchor_witness_intent_pg_v2._v28_exact_paid_owner_source_v1(
  pg_catalog.repeat('a', 64)
);

SELECT 'WORKFLOW_AUTHORITY_LOCK|'
  || effect_id
  || '|' || intent_id
  || '|' || protected_consumer_outbox_id
  || '|' || pg_catalog.length(protected_envelope_sha256)::text
  || '|' || (consumed_at >= admitted_at)::text
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
  pg_catalog.repeat('d', 64)
);

SELECT 'WORKFLOW_LOCATOR|'
  || business_root_id
  || '|' || invoice_id::text
  || '|' || expected_invoice_version::text
  || '|' || pg_catalog.length(protected_effect_payload_sha256)::text
  || '|' || pg_catalog.length(protected_locator_sha256)::text
  || '|' || pg_catalog.length(protected_envelope_sha256)::text
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_authority_locator_v1(
  pg_catalog.repeat('d', 64)
);

DO $workflow_authority_refusals$
BEGIN
  BEGIN
    PERFORM *
    FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
      pg_catalog.repeat('a', 64)
    );
    RAISE EXCEPTION 'revoked exact-paid effect was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2301' THEN NULL;
  END;

  BEGIN
    PERFORM *
    FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_authority_v1(
      pg_catalog.repeat('9', 64)
    );
    RAISE EXCEPTION 'missing exact-paid authority bundle was accepted';
  EXCEPTION
    WHEN SQLSTATE 'P2301' THEN NULL;
  END;
END
$workflow_authority_refusals$;

INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings (
  database_role,
  business_root_id,
  runtime_mode,
  active
) VALUES (
  'w2cpay_fa_exact_paid_workflow_login',
  'root.finality.primary',
  'WORKFLOW_AUTHORITY',
  true
);

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_fa_exact_paid_workflow_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(text)
TO w2cpay_fa_exact_paid_workflow_login;

RESET ROLE;

SET SESSION AUTHORIZATION w2cpay_fa_exact_paid_workflow_login;
SELECT 'WORKFLOW_RUNTIME_BINDING|'
  || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(
    'root.finality.primary'
  )::text;
DO $workflow_runtime_refusal$
BEGIN
  BEGIN
    PERFORM
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(
        'root.finality.other'
      );
    RAISE EXCEPTION 'cross-root exact-paid runtime binding was accepted';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
END
$workflow_runtime_refusal$;
RESET SESSION AUTHORIZATION;

SET ROLE w2cpay_fa_workflow_owner;
REVOKE EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_runtime_v1(text)
FROM w2cpay_fa_exact_paid_workflow_login;
REVOKE USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
FROM w2cpay_fa_exact_paid_workflow_login;
RESET ROLE;

SELECT 'SCHEMA56_TYPES='
  || pg_catalog.count(*)::text
  || '|' || pg_catalog.count(*) FILTER (
    WHERE t.typowner = 'w2cpay_fa_intent_owner'::regrole
  )::text
FROM pg_catalog.pg_type t
JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
  AND t.typtype = 'd';

SELECT 'SCHEMA56_INTENT='
  || relation_counts.relations::text
  || '|' || relation_counts.owned_relations::text
  || '|' || trigger_counts.authority_triggers::text
  || '|' || function_counts.functions::text
  || '|' || function_counts.owned_functions::text
FROM (
  SELECT
    pg_catalog.count(*) AS relations,
    pg_catalog.count(*) FILTER (
      WHERE c.relowner = 'w2cpay_fa_intent_owner'::regrole
    ) AS owned_relations
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND c.relkind = 'r'
) relation_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS authority_triggers
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
    AND NOT t.tgisinternal
) trigger_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS functions,
    pg_catalog.count(*) FILTER (
      WHERE p.proowner = 'w2cpay_fa_intent_owner'::regrole
    ) AS owned_functions
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_intent_pg_v2'
) function_counts;

SELECT 'SCHEMA56_DISPATCH='
  || relation_counts.relations::text
  || '|' || relation_counts.owned_relations::text
  || '|' || trigger_counts.authority_triggers::text
  || '|' || function_counts.functions::text
  || '|' || function_counts.owned_functions::text
  || '|' || domain_counts.domains::text
  || '|' || domain_counts.owned_domains::text
FROM (
  SELECT
    pg_catalog.count(*) AS relations,
    pg_catalog.count(*) FILTER (
      WHERE c.relowner = 'w2cpay_fa_dispatch_owner'::regrole
    ) AS owned_relations
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
    AND c.relkind = 'r'
) relation_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS authority_triggers
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
    AND NOT t.tgisinternal
) trigger_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS functions,
    pg_catalog.count(*) FILTER (
      WHERE p.proowner = 'w2cpay_fa_dispatch_owner'::regrole
    ) AS owned_functions
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
) function_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS domains,
    pg_catalog.count(*) FILTER (
      WHERE t.typowner = 'w2cpay_fa_dispatch_owner'::regrole
    ) AS owned_domains
  FROM pg_catalog.pg_type t
  JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_pg_v2'
    AND t.typtype = 'd'
) domain_counts;

SELECT 'SCHEMA56_FENCE='
  || relation_counts.relations::text
  || '|' || relation_counts.owned_relations::text
  || '|' || trigger_counts.authority_triggers::text
  || '|' || function_counts.functions::text
  || '|' || function_counts.owned_functions::text
FROM (
  SELECT
    pg_catalog.count(*) AS relations,
    pg_catalog.count(*) FILTER (
      WHERE c.relowner = 'w2cpay_fa_fence_owner'::regrole
    ) AS owned_relations
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'
    AND c.relkind = 'r'
) relation_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS authority_triggers
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'
    AND NOT t.tgisinternal
) trigger_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS functions,
    pg_catalog.count(*) FILTER (
      WHERE p.proowner = 'w2cpay_fa_fence_owner'::regrole
    ) AS owned_functions
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'
) function_counts;

SELECT 'SCHEMA56_ADMISSION='
  || relation_counts.relations::text
  || '|' || relation_counts.owned_relations::text
  || '|' || trigger_counts.authority_triggers::text
  || '|' || function_counts.functions::text
  || '|' || function_counts.owned_functions::text
  || '|' || snapshot_type_counts.types::text
  || '|' || snapshot_type_counts.owned_types::text
FROM (
  SELECT
    pg_catalog.count(*) AS relations,
    pg_catalog.count(*) FILTER (
      WHERE c.relowner = 'w2cpay_fa_admission_owner'::regrole
    ) AS owned_relations
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND c.relkind = 'r'
) relation_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS authority_triggers
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND NOT t.tgisinternal
) trigger_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS functions,
    pg_catalog.count(*) FILTER (
      WHERE p.proowner = 'w2cpay_fa_admission_owner'::regrole
    ) AS owned_functions
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
) function_counts
CROSS JOIN (
  SELECT
    pg_catalog.count(*) AS types,
    pg_catalog.count(*) FILTER (
      WHERE t.typowner = 'w2cpay_fa_admission_owner'::regrole
    ) AS owned_types
  FROM pg_catalog.pg_type t
  JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_admission_pg_v2'
    AND t.typname = 'stored_consumption_snapshot_v2'
) snapshot_type_counts;

SELECT 'SCHEMA56_WORKFLOW='
  || relation_counts.relations::text
  || '|' || relation_counts.owned_relations::text
  || '|' || trigger_counts.immutable_triggers::text
FROM (
  SELECT
    pg_catalog.count(*) AS relations,
    pg_catalog.count(*) FILTER (
      WHERE c.relowner = 'w2cpay_fa_workflow_owner'::regrole
    ) AS owned_relations
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
    AND c.relkind = 'r'
) relation_counts
CROSS JOIN (
  SELECT pg_catalog.count(*) AS immutable_triggers
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
    AND NOT t.tgisinternal
) trigger_counts;

SELECT 'RUNTIME_TABLE_PRIVILEGES=' || pg_catalog.count(*)::text
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN pg_catalog.unnest(ARRAY[
  'w2cpay_fa_admission_login'::name,
  'w2cpay_fa_fence_consumption_login'::name,
  'w2cpay_fa_exact_paid_workflow_login'::name
]) roles(role_name)
CROSS JOIN pg_catalog.unnest(ARRAY[
  'SELECT'::text,
  'INSERT'::text,
  'UPDATE'::text,
  'DELETE'::text,
  'TRUNCATE'::text,
  'REFERENCES'::text,
  'TRIGGER'::text
]) privileges(privilege_name)
WHERE n.nspname IN (
    'w2cpay_finality_anchor_witness_intent_pg_v2',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2',
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
    'w2cpay_finality_anchor_witness_admission_pg_v2',
    'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  )
  AND c.relkind = 'r'
  AND pg_catalog.has_table_privilege(
    roles.role_name,
    c.oid,
    privileges.privilege_name
  );

SELECT 'WORKFLOW_OWNER_CROSS_TABLE_PRIVILEGES=' || pg_catalog.count(*)::text
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN pg_catalog.unnest(ARRAY[
  'SELECT'::text,
  'INSERT'::text,
  'UPDATE'::text,
  'DELETE'::text,
  'TRUNCATE'::text,
  'REFERENCES'::text,
  'TRIGGER'::text
]) privileges(privilege_name)
WHERE n.nspname IN (
    'w2cpay_finality_anchor_witness_intent_pg_v2',
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
    'w2cpay_finality_anchor_witness_admission_pg_v2'
  )
  AND c.relkind = 'r'
  AND pg_catalog.has_table_privilege(
    'w2cpay_fa_workflow_owner',
    c.oid,
    privileges.privilege_name
  );

SELECT 'WORKFLOW_OWNER_CROSS_EXECUTE=' || pg_catalog.count(*)::text
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname IN (
    'w2cpay_finality_anchor_witness_intent_pg_v2',
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
    'w2cpay_finality_anchor_witness_admission_pg_v2'
  )
  AND pg_catalog.has_function_privilege(
    'w2cpay_fa_workflow_owner',
    p.oid,
    'EXECUTE'
  );

DO $test$
BEGIN
  PERFORM *
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
    '018f1234-5678-7abc-8def-0123456789c1'::uuid,
    'inv_01ARZ3NDEKTSV4RRFFQ69G5FAV',
    '018f1234-5678-7abc-8def-0123456789c2'::uuid,
    1,
    NULL::uuid,
    NULL::text,
    '018f1234-5678-7abc-8def-0123456789c3'::uuid,
    '018f1234-5678-7abc-8def-0123456789c4'::uuid,
    '018f1234-5678-7abc-8def-0123456789c5'::uuid,
    '018f1234-5678-7abc-8def-0123456789c6'::uuid,
    'TRON', 'USDT', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 6::smallint,
    '1.000000000000000000', '1.000000000000000000',
    '0.000000000000000001', '0.000000000000000000',
    '1000000', '1000000', '0', '0',
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    pg_catalog.decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex'),
    '018f1234-5678-7abc-8def-0123456789c7'::uuid,
    '1.000000000000000000', 'TEST_AUTHORITY',
    '2023-11-14 23:13:20+00'::timestamp with time zone,
    'PENDING', 'NONE', false, 7,
    '2023-11-14 22:13:20+00'::timestamp with time zone,
    NULL::timestamp with time zone, NULL::timestamp with time zone,
    '2023-11-14 23:13:20+00'::timestamp with time zone,
    NULL::timestamp with time zone, NULL::timestamp with time zone,
    '2023-11-15 00:13:20+00'::timestamp with time zone,
    '2023-11-15 01:13:20+00'::timestamp with time zone,
    '2023-11-14 22:13:20+00'::timestamp with time zone,
    '2023-11-14 22:43:20+00'::timestamp with time zone
  );
  RAISE EXCEPTION 'invalid predecessor amount was accepted';
EXCEPTION
  WHEN SQLSTATE '22023' THEN NULL;
END
$test$;

SELECT 'CATALOG='
  || pg_catalog.count(*)::text
  || '|' || pg_catalog.count(*) FILTER (
    WHERE p.proowner = 'w2cpay_fa_workflow_owner'::regrole
      AND p.prosecdef
  )::text
  || '|0'
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2';

SELECT 'RUNTIME_EXECUTE=' || pg_catalog.count(*)::text
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
CROSS JOIN pg_catalog.unnest(ARRAY[
  'w2cpay_fa_admission_login'::name,
  'w2cpay_fa_fence_consumption_login'::name,
  'w2cpay_fa_exact_paid_workflow_login'::name
]) roles(role_name)
WHERE n.nspname = 'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'
  AND pg_catalog.has_function_privilege(roles.role_name, p.oid, 'EXECUTE');
