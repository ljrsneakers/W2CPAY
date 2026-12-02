-- Schema56 source unit: owner-only dispatch-fence authority relations.
-- It must be installed after the Intent and Dispatch relation source units in
-- the same migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_intent_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_fence_owner;
GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_fence_owner;
GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
TO w2cpay_fa_fence_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
TO w2cpay_fa_fence_owner;

SET LOCAL ROLE w2cpay_fa_dispatch_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
TO w2cpay_fa_fence_owner;
GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
TO w2cpay_fa_fence_owner;

SET LOCAL ROLE w2cpay_fa_fence_owner;

CREATE TABLE
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  runtime_mode text NOT NULL
    CHECK (runtime_mode IN ('FENCED_DISPATCHER', 'FENCE_CONSUMPTION')),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, runtime_mode)
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (
  armed_fence_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  armed_fence_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(armed_fence_raw) BETWEEN 2 AND 16384),
  fence_spec_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  fence_spec_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(fence_spec_raw) BETWEEN 2 AND 16384),
  phase text NOT NULL CHECK (phase IN ('ARMED', 'CONSUMED')),
  durable_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  witness_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_manifest_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  current_witness_policy_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  principal_binding_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_generation bigint NOT NULL
    CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  consumed_fence_raw bytea,
  consumed_fence_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  consumed_record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  stored_consumption_outcome_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  armed_at timestamp with time zone NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  consumed_at timestamp with time zone,
  UNIQUE (principal_id, idempotency_key),
  FOREIGN KEY (intent_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (intent_id),
  FOREIGN KEY (effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (effect_id),
  FOREIGN KEY (principal_id, idempotency_key)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      principal_id,
      idempotency_key
    ),
  FOREIGN KEY (endpoint_manifest_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
      manifest_sha256
    ),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
      server_ca_generation,
      server_ca_bundle_sha256
    ),
  FOREIGN KEY (principal_id, mapping_generation, client_certificate_spki_sha256)
    REFERENCES
      w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
        principal_id,
        mapping_generation,
        client_certificate_spki_sha256
      ),
  CHECK (
    armed_fence_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(armed_fence_raw)
  ),
  CHECK (
    fence_spec_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(fence_spec_raw)
  ),
  CHECK (
    (
      phase = 'ARMED'
      AND consumed_fence_raw IS NULL
      AND consumed_fence_sha256 IS NULL
      AND consumed_record_sha256 IS NULL
      AND stored_consumption_outcome_sha256 IS NULL
      AND consumed_at IS NULL
    ) OR (
      phase = 'CONSUMED'
      AND consumed_fence_raw IS NOT NULL
      AND pg_catalog.octet_length(consumed_fence_raw) BETWEEN 2 AND 16384
      AND consumed_fence_sha256 =
        w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(consumed_fence_raw)
      AND consumed_record_sha256 IS NOT NULL
      AND stored_consumption_outcome_sha256 IS NOT NULL
      AND consumed_at IS NOT NULL
    )
  )
);

CREATE INDEX armed_fences_by_principal_v2
ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (principal_id)
WHERE phase = 'ARMED';

CREATE INDEX armed_fences_by_ca_v2
ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (
  server_ca_generation,
  server_ca_bundle_sha256
)
WHERE phase = 'ARMED';

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._deny_fence_change_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'dispatch fence is immutable';
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._protected_fence_transition_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  IF TG_OP <> 'UPDATE'
     OR pg_catalog.current_setting(
       'w2cpay.witness_dispatch_fence_pg_v2_consume',
       true
     ) IS DISTINCT FROM 'on'
     OR OLD.phase IS DISTINCT FROM 'ARMED'
     OR NEW.phase IS DISTINCT FROM 'CONSUMED'
     OR NEW.consumed_fence_raw IS NULL
     OR NEW.consumed_fence_sha256 IS NULL
     OR NEW.consumed_record_sha256 IS NULL
     OR NEW.stored_consumption_outcome_sha256 IS NULL
     OR NEW.consumed_at IS NULL
     OR (
       pg_catalog.to_jsonb(NEW)
       - 'phase'
       - 'consumed_fence_raw'
       - 'consumed_fence_sha256'
       - 'consumed_record_sha256'
       - 'stored_consumption_outcome_sha256'
       - 'consumed_at'
     ) IS DISTINCT FROM (
       pg_catalog.to_jsonb(OLD)
       - 'phase'
       - 'consumed_fence_raw'
       - 'consumed_fence_sha256'
       - 'consumed_record_sha256'
       - 'stored_consumption_outcome_sha256'
       - 'consumed_at'
     ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102',
      MESSAGE = 'invalid protected fence transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER protected_dispatch_fence_transition
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
FOR EACH ROW
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._protected_fence_transition_v2();

CREATE TRIGGER no_truncate_dispatch_fences
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
FOR EACH STATEMENT
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._deny_fence_change_v2();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._deny_fence_change_v2(),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._protected_fence_transition_v2()
FROM PUBLIC;
