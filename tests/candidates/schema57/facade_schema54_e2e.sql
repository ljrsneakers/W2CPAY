\set ON_ERROR_STOP on

\if :{?facade_request_base64}
\else
  \set facade_request_base64 IyQ=
\endif
\if :{?facade_record_base64}
\else
  \set facade_record_base64 Jyg=
\endif
\if :{?facade_before_state_base64}
\else
  \set facade_before_state_base64 KSo=
\endif
\if :{?facade_after_state_base64}
\else
  \set facade_after_state_base64 Kyw=
\endif
\if :{?facade_manifest_base64}
\else
  \set facade_manifest_base64 ISI=
\endif
\if :{?facade_durable_intent_base64}
\else
  \set facade_durable_intent_base64 JSY=
\endif
\if :{?facade_principal_binding_sha256}
\else
  \set facade_principal_binding_sha256 9999999999999999999999999999999999999999999999999999999999999999
\endif
\if :{?facade_locked_intent_sha256}
\else
  \set facade_locked_intent_sha256 eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
\endif
\if :{?facade_fence_spec_base64}
\else
  \set facade_fence_spec_base64 OTo=
\endif
\if :{?facade_armed_fence_base64}
\else
  \set facade_armed_fence_base64 Nzg=
\endif
\if :{?facade_mechanics_operation_id}
\else
  \set facade_mechanics_operation_id operation.writer.schema56
\endif
\if :{?facade_mechanics_target_id}
\else
  \set facade_mechanics_target_id aggregate.writer.schema56
\endif
\if :{?facade_mechanics_before_sha256}
\else
  \set facade_mechanics_before_sha256 6666666666666666666666666666666666666666666666666666666666666666
\endif
\if :{?facade_mechanics_after_sha256}
\else
  \set facade_mechanics_after_sha256 7777777777777777777777777777777777777777777777777777777777777777
\endif
\if :{?facade_seed_only}
\else
  \set facade_seed_only false
\endif
\if :{?facade_real_canonical_seed}
\else
  \set facade_real_canonical_seed false
\endif

-- Disposable end-to-end authority carrier for the reviewed SQL071 Invoice.
-- Every byte used by the facade is owner-held; the runtime supplies only the
-- business root and effect digest.
BEGIN;

SELECT invoice_state.id::text AS id,
  invoice_state.invoice_version::text AS invoice_version
FROM payments.invoices AS invoice_state
WHERE invoice_state.invoice_no = 'inv_01K07100000000000000000000'
\gset facade_invoice_
SELECT w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
  'prepare', pg_catalog.decode(:'facade_request_base64', 'base64')
) AS mutation_sha
\gset facade_

SET LOCAL ROLE w2cpay_fa_intent_owner;
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
  server_ca_generation, server_ca_bundle_sha256
) VALUES (
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  )
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
  manifest_sha256, manifest_raw, https_authority, server_name, alpn,
  server_spki_sha256, server_ca_bundle_sha256, server_ca_generation,
  client_principal_id, client_certificate_spki_sha256,
  client_spki_mapping_generation, witness_namespace, witness_policy_sha256,
  prepare_path, finalize_path, resolve_path
) VALUES (
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_manifest_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_manifest_base64', 'base64'),
  'writer.example:443', 'writer.example',
  'http/1.1', pg_catalog.repeat('2', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  1, 'principal.writer.schema56', pg_catalog.repeat('3', 64), 1,
  'namespace.writer.schema56', pg_catalog.repeat('f', 64),
  '/v2/prepare', '/v2/finalize', '/v2/idempotency-results/resolve'
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (
  principal_id, state_namespace, principal_binding_sha256,
  principal_authorization_generation, allowed_operation,
  current_policy_revision, current_witness_policy_sha256,
  endpoint_manifest_sha256
) VALUES (
  'principal.writer.schema56', 'namespace.writer.schema56',
  :'facade_principal_binding_sha256', 1, 'prepare', 1,
  pg_catalog.repeat('f', 64),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_manifest_base64', 'base64')
  )
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (
  effect_id, intent_id, principal_id, idempotency_key, state_namespace,
  operation, mutation_request_sha256, canonical_request_raw, policy_revision,
  endpoint_manifest_sha256, effect_payload_operation_id,
  effect_payload_target_aggregate_id, effect_payload_expected_aggregate_version,
  effect_payload_expected_aggregate_state_sha256,
  effect_payload_next_aggregate_version,
  effect_payload_next_aggregate_state_sha256
) VALUES (
  pg_catalog.repeat('d', 64), 'intent.writer.schema56',
  'principal.writer.schema56', 'idempotency.writer.schema56',
  'namespace.writer.schema56', 'prepare',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare', pg_catalog.decode(:'facade_request_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_request_base64', 'base64'), 1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_manifest_base64', 'base64')
  ),
  :'facade_mechanics_operation_id', :'facade_mechanics_target_id', 1,
  :'facade_mechanics_before_sha256', 2, :'facade_mechanics_after_sha256'
);
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
  intent_id, effect_id, principal_id, state_namespace, operation,
  idempotency_key, mutation_request_sha256, canonical_request_raw,
  endpoint_manifest_sha256, policy_revision, phase, canonical_intent_sha256,
  canonical_intent_raw, observed_record_raw, observed_record_sha256
) VALUES (
  'intent.writer.schema56', pg_catalog.repeat('d', 64),
  'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
  'idempotency.writer.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
    'prepare', pg_catalog.decode(:'facade_request_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_request_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_manifest_base64', 'base64')
  ),
  1, 'RESOLVE_ONLY',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_durable_intent_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_durable_intent_base64', 'base64'),
  pg_catalog.decode(:'facade_record_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  )
);

RESET ROLE;
SET LOCAL ROLE w2cpay_fa_dispatch_owner;
INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
  server_ca_generation, server_ca_bundle_sha256,
  canonical_server_ca_bundle_raw
) VALUES (
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  pg_catalog.decode('0d0e', 'hex')
);
INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id, mapping_generation, client_certificate_spki_sha256,
  client_certificate_chain_der, credential_locator
) VALUES (
  'principal.writer.schema56', 1, pg_catalog.repeat('3', 64),
  ARRAY[pg_catalog.decode('3536', 'hex')]::bytea[],
  'credential.writer.schema56.g1'
);
INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id, mapping_generation, client_certificate_spki_sha256
) VALUES ('principal.writer.schema56', 1, pg_catalog.repeat('3', 64));

RESET ROLE;
SET LOCAL ROLE w2cpay_fa_admission_owner;
WITH invoice_locator AS MATERIALIZED (
  SELECT :'facade_invoice_id'::uuid AS id,
    :'facade_invoice_invoice_version'::bigint AS invoice_version
), protected_documents AS MATERIALIZED (
  SELECT
    pg_catalog.convert_to(
      '{"schema":"w2cpay.finality-anchor-witness-workflow-effect.v2"'
      || ',"business_root_id":"root.finality.primary"'
      || ',"effect_id":' || pg_catalog.to_json(pg_catalog.repeat('d', 64))::text
      || ',"intent_id":"intent.writer.schema56"'
      || ',"durable_intent_sha256":' || pg_catalog.to_json(
        w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
          pg_catalog.decode(:'facade_durable_intent_base64', 'base64')
        )
      )::text
      || ',"mutation_request_sha256":' ||
        pg_catalog.to_json(:'facade_mutation_sha'::text)::text
      || ',"operation_id":' ||
        pg_catalog.to_json(:'facade_mechanics_operation_id'::text)::text
      || ',"operation_kind":"advance-finality-journal"'
      || ',"target_aggregate_id":' ||
        pg_catalog.to_json(:'facade_mechanics_target_id'::text)::text
      || ',"expected_aggregate_version":1'
      || ',"expected_aggregate_state_sha256":' ||
        pg_catalog.to_json(:'facade_mechanics_before_sha256'::text)::text
      || ',"next_aggregate_version":2'
      || ',"next_aggregate_state_sha256":' ||
        pg_catalog.to_json(:'facade_mechanics_after_sha256'::text)::text
      || '}', 'UTF8'
    ) AS effect_raw,
    pg_catalog.int4send(pg_catalog.octet_length(locator_domain)) || locator_domain
      || pg_catalog.int4send(pg_catalog.octet_length(locator_intent)) || locator_intent
      || pg_catalog.int4send(16) || pg_catalog.uuid_send(invoice_locator.id)
      || pg_catalog.int4send(8) || pg_catalog.int8send(invoice_locator.invoice_version)
      AS locator_raw
  FROM invoice_locator
  CROSS JOIN LATERAL (
    SELECT
      pg_catalog.convert_to(
        'W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1', 'UTF8'
      ) || pg_catalog.decode('00', 'hex') AS locator_domain,
      pg_catalog.convert_to('intent.writer.schema56', 'UTF8') AS locator_intent
  ) AS locator_fields
), protected_envelope AS MATERIALIZED (
  SELECT
    pg_catalog.int4send(pg_catalog.octet_length(envelope_domain)) || envelope_domain
      || pg_catalog.int4send(pg_catalog.octet_length(effect_raw)) || effect_raw
      || pg_catalog.int4send(pg_catalog.octet_length(locator_raw)) || locator_raw
      AS envelope_raw
  FROM protected_documents
  CROSS JOIN LATERAL (
    SELECT pg_catalog.convert_to(
      'W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1', 'UTF8'
    ) || pg_catalog.decode('00', 'hex') AS envelope_domain
  ) AS envelope_fields
)
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id, intent_id, outbox_id, payload_raw, payload_sha256
)
SELECT pg_catalog.repeat('d', 64), 'intent.writer.schema56',
  'outbox.writer.schema56', envelope_raw,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(envelope_raw)
FROM protected_envelope;

\if :facade_real_canonical_seed
WITH consumer AS MATERIALIZED (
  SELECT outbox_id, payload_raw, payload_sha256::text
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  WHERE effect_id = pg_catalog.repeat('d', 64)
), stored_fields AS MATERIALIZED (
  SELECT pg_catalog.convert_to(
    '{"Schema":"w2cpay.finality-anchor-witness-consumption.v2"'
    || ',"IntentID":"intent.writer.schema56"'
    || ',"DurableIntentSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_durable_intent_base64', 'base64')
      )
    )::text
    || ',"IntentSHA256":' ||
      pg_catalog.to_json(:'facade_locked_intent_sha256'::text)::text
    || ',"EffectID":' || pg_catalog.to_json(pg_catalog.repeat('d', 64))::text
    || ',"PrincipalID":"principal.writer.schema56"'
    || ',"StateNamespace":"namespace.writer.schema56"'
    || ',"Operation":"prepare"'
    || ',"IdempotencyKey":"idempotency.writer.schema56"'
    || ',"MutationRequestSHA256":' ||
      pg_catalog.to_json(:'facade_mutation_sha'::text)::text
    || ',"WitnessEndpointPolicySHA256":' ||
      pg_catalog.to_json(pg_catalog.repeat('f', 64))::text
    || ',"WitnessPolicyRevision":1'
    || ',"RecordRaw":null,"RecordSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_record_base64', 'base64')
      )
    )::text
    || ',"BeforeStateRaw":null,"BeforeStateSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_before_state_base64', 'base64')
      )
    )::text
    || ',"AfterStateRaw":null,"AfterStateSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_after_state_base64', 'base64')
      )
    )::text
    || ',"OutboxID":' || pg_catalog.to_json(consumer.outbox_id)::text
    || ',"OutboxIntentID":"intent.writer.schema56"'
    || ',"OutboxEffectID":' || pg_catalog.to_json(pg_catalog.repeat('d', 64))::text
    || ',"OutboxRecordSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_record_base64', 'base64')
      )
    )::text
    || ',"OutboxPolicyRevision":1'
    || ',"OutboxBeforeStateSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_before_state_base64', 'base64')
      )
    )::text
    || ',"OutboxAfterStateSHA256":' || pg_catalog.to_json(
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        pg_catalog.decode(:'facade_after_state_base64', 'base64')
      )
    )::text
    || ',"OutboxPayloadRaw":null,"OutboxPayloadSHA256":' ||
      pg_catalog.to_json(consumer.payload_sha256)::text
    || ',"VerifiedAt":"2026-08-26T00:00:00.000000Z"'
    || ',"ValidThrough":"2026-08-26T01:00:00.000000Z"'
    || ',"AdmittedAt":"2026-08-26T00:01:00.000000Z"'
    || ',"OutcomeSHA256":""}', 'UTF8'
  ) AS raw, consumer.payload_raw
  FROM consumer
)
SELECT w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
  pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_WITNESS_ADMISSION_V2', 'UTF8')
  || pg_catalog.int8send(pg_catalog.octet_length(pg_catalog.convert_to(
    'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2', 'UTF8'
  )))
  || pg_catalog.convert_to(
    'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2', 'UTF8'
  )
  || pg_catalog.int8send(pg_catalog.octet_length(stored_fields.raw))
  || stored_fields.raw
  || pg_catalog.int8send(pg_catalog.octet_length(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  )) || pg_catalog.decode(:'facade_record_base64', 'base64')
  || pg_catalog.int8send(pg_catalog.octet_length(
    pg_catalog.decode(:'facade_before_state_base64', 'base64')
  )) || pg_catalog.decode(:'facade_before_state_base64', 'base64')
  || pg_catalog.int8send(pg_catalog.octet_length(
    pg_catalog.decode(:'facade_after_state_base64', 'base64')
  )) || pg_catalog.decode(:'facade_after_state_base64', 'base64')
  || pg_catalog.int8send(pg_catalog.octet_length(stored_fields.payload_raw))
  || stored_fields.payload_raw
) AS outcome_sha
FROM stored_fields
\gset facade_
SELECT pg_catalog.encode(pg_catalog.convert_to(
  '{"schema":"w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2"'
  || ',"fence_identity_sha256":' || pg_catalog.to_json(
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode(:'facade_armed_fence_base64', 'base64')
    )
  )::text
  || ',"record_sha256":' || pg_catalog.to_json(
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.decode(:'facade_record_base64', 'base64')
    )
  )::text
  || ',"stored_consumption_outcome_sha256":' ||
    pg_catalog.to_json(:'facade_outcome_sha'::text)::text || '}', 'UTF8'
), 'base64') AS consumed_fence_base64
\gset facade_
\else
\set facade_outcome_sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
\set facade_consumed_fence_base64 Ozw=
\endif

INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
  intent_id, durable_intent_sha256, locked_intent_sha256, effect_id,
  principal_id, state_namespace, operation, idempotency_key,
  mutation_request_sha256, endpoint_policy_sha256, policy_revision,
  record_raw, record_sha256, verified_at, valid_through, admitted_at,
  outcome_sha256
) VALUES (
  'intent.writer.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_durable_intent_base64', 'base64')
  ),
  :'facade_locked_intent_sha256', pg_catalog.repeat('d', 64),
  'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
  'idempotency.writer.schema56',
  :'facade_mutation_sha',
  pg_catalog.repeat('f', 64), 1,
  pg_catalog.decode(:'facade_record_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  ),
  '2026-08-26 00:00:00+00', '2026-08-26 01:00:00+00',
  '2026-08-26 00:01:00+00', :'facade_outcome_sha'
);
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
  effect_id, intent_id, record_sha256, outcome_sha256
) VALUES (
  pg_catalog.repeat('d', 64), 'intent.writer.schema56',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  ), :'facade_outcome_sha'
);
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
  intent_id, state_namespace, before_state_raw, before_state_sha256,
  after_state_raw, after_state_sha256, record_sha256
) VALUES (
  'intent.writer.schema56', 'namespace.writer.schema56',
  pg_catalog.decode(:'facade_before_state_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_before_state_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_after_state_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_after_state_base64', 'base64')
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  )
);
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
  outbox_id, intent_id, effect_id, record_sha256, policy_revision,
  before_state_sha256, after_state_sha256, payload_raw, payload_sha256
)
SELECT carrier.outbox_id, carrier.intent_id, carrier.effect_id,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  ),
  1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_before_state_base64', 'base64')
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_after_state_base64', 'base64')
  ),
  carrier.payload_raw, carrier.payload_sha256
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  AS carrier
WHERE carrier.effect_id = pg_catalog.repeat('d', 64);

RESET ROLE;
SET LOCAL ROLE w2cpay_fa_fence_owner;
INSERT INTO w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (
  armed_fence_sha256, armed_fence_raw, fence_spec_sha256, fence_spec_raw,
  phase, durable_intent_sha256, intent_id, effect_id, principal_id,
  witness_namespace, operation, idempotency_key, mutation_request_sha256,
  endpoint_manifest_sha256, policy_revision, current_witness_policy_sha256,
  principal_binding_sha256, server_ca_generation, server_ca_bundle_sha256,
  mapping_generation, client_certificate_spki_sha256, consumed_fence_raw,
  consumed_fence_sha256, consumed_record_sha256,
  stored_consumption_outcome_sha256, armed_at, consumed_at
) VALUES (
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_armed_fence_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_armed_fence_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_fence_spec_base64', 'base64')
  ),
  pg_catalog.decode(:'facade_fence_spec_base64', 'base64'), 'CONSUMED',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_durable_intent_base64', 'base64')
  ),
  'intent.writer.schema56', pg_catalog.repeat('d', 64),
  'principal.writer.schema56', 'namespace.writer.schema56', 'prepare',
  'idempotency.writer.schema56',
  :'facade_mutation_sha',
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_manifest_base64', 'base64')
  ),
  1, pg_catalog.repeat('f', 64), :'facade_principal_binding_sha256', 1,
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode('0d0e', 'hex')
  ),
  1, pg_catalog.repeat('3', 64),
  pg_catalog.decode(:'facade_consumed_fence_base64', 'base64'),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_consumed_fence_base64', 'base64')
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
    pg_catalog.decode(:'facade_record_base64', 'base64')
  ),
  :'facade_outcome_sha', '2026-08-26 00:00:00+00',
  '2026-08-26 00:02:00+00'
);

RESET ROLE;
SET LOCAL ROLE w2cpay_fa_workflow_owner;
INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings (
  database_role, business_root_id, runtime_mode, active
) VALUES (
  'w2cpay_fa_exact_paid_workflow_login', 'root.finality.primary',
  'WORKFLOW_AUTHORITY', true
) ON CONFLICT (database_role) DO NOTHING;
GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
TO w2cpay_fa_exact_paid_workflow_login;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .apply_or_resolve_v28_exact_paid_v1(text, text)
TO w2cpay_fa_exact_paid_workflow_login;
RESET ROLE;
COMMIT;

\if :facade_seed_only
SELECT 'FACADE_SEED_ONLY' AS marker,
  (SELECT pg_catalog.count(*) FROM
    w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  ) AS carriers;
\else
-- First call owns the only commit-capable result.
BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET LOCAL ROLE w2cpay_table_owner;
ALTER TABLE payments.invoices
  DISABLE TRIGGER trg_invoice_create_fulfillment_hold;
DROP TRIGGER ct_assert_v28_payment_allocation ON payments.payment_allocations;
CREATE CONSTRAINT TRIGGER ct_assert_v28_payment_allocation
AFTER INSERT OR UPDATE OR DELETE ON payments.payment_allocations
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1();
RESET ROLE;
SET SESSION AUTHORIZATION w2cpay_fa_exact_paid_workflow_login;
SELECT applied.status, applied.commit_required,
  pg_catalog.encode(public.digest(applied.receipt_raw, 'sha256'), 'hex') AS receipt_sha
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  .apply_or_resolve_v28_exact_paid_v1(
    'root.finality.primary', pg_catalog.repeat('d', 64)
  ) AS applied
\gset first_facade_
COMMIT;
RESET SESSION AUTHORIZATION;

SELECT 1 / (
  (:'first_facade_status' = 'APPLIED_EXACT')
  AND (:'first_facade_commit_required')::boolean
)::integer AS first_facade_assertion;

SELECT
  (SELECT pg_catalog.count(*) FROM payments.payment_allocations)::text AS allocations,
  (SELECT pg_catalog.count(*) FROM payments.invoice_status_history)::text AS histories,
  (SELECT pg_catalog.count(*) FROM infra.outbox_events)::text AS outbox_events,
  (SELECT pg_catalog.count(*) FROM fulfillment.holds)::text AS holds,
  (SELECT pg_catalog.count(*) FROM
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
  )::text AS receipts,
  (SELECT pg_catalog.count(*) FROM
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
  )::text AS acks
\gset before_replay_

-- Replay must return the permanent bytes without touching any business table.
BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;
SET SESSION AUTHORIZATION w2cpay_fa_exact_paid_workflow_login;
SELECT replay.status, replay.commit_required,
  pg_catalog.encode(public.digest(replay.receipt_raw, 'sha256'), 'hex') AS receipt_sha
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  .apply_or_resolve_v28_exact_paid_v1(
    'root.finality.primary', pg_catalog.repeat('d', 64)
  ) AS replay
\gset replay_facade_
COMMIT;
RESET SESSION AUTHORIZATION;

SELECT 1 / (
  (:'replay_facade_status' = 'APPLIED_EXACT')
  AND NOT (:'replay_facade_commit_required')::boolean
  AND (:'replay_facade_receipt_sha' = :'first_facade_receipt_sha')
  AND (SELECT pg_catalog.count(*) FROM payments.payment_allocations)::text = :'before_replay_allocations'
  AND (SELECT pg_catalog.count(*) FROM payments.invoice_status_history)::text = :'before_replay_histories'
  AND (SELECT pg_catalog.count(*) FROM infra.outbox_events)::text = :'before_replay_outbox_events'
  AND (SELECT pg_catalog.count(*) FROM fulfillment.holds)::text = :'before_replay_holds'
  AND (SELECT pg_catalog.count(*) FROM
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
  )::text = :'before_replay_receipts'
  AND (SELECT pg_catalog.count(*) FROM
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
  )::text = :'before_replay_acks'
)::integer AS replay_facade_assertion;

SELECT 'FACADE_E2E' AS marker,
  :'first_facade_status' AS first_status,
  (:'first_facade_commit_required')::boolean AS first_commit_required,
  :'replay_facade_status' AS replay_status,
  (:'replay_facade_commit_required')::boolean AS replay_commit_required,
  (:'replay_facade_receipt_sha' = :'first_facade_receipt_sha') AS same_receipt,
  (SELECT status FROM payments.invoices
    WHERE invoice_no = 'inv_01K07100000000000000000000') AS invoice_status;
\endif
