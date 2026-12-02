-- Schema56 source unit: owner-only durable intent authority relations.
-- It must be installed after schema56_intent_core_types_v1.sql in the same
-- migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_intent_owner;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
  raw bytea
) RETURNS text
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
SELECT pg_catalog.encode(public.digest(raw, 'sha256'), 'hex');
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
  operation text,
  raw bytea
) RETURNS text
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
SELECT pg_catalog.encode(
  public.digest(
    pg_catalog.convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || pg_catalog.convert_to(operation, 'UTF8')
    || pg_catalog.decode('00', 'hex')
    || raw,
    'sha256'
  ),
  'hex'
);
$function$;

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'CREATOR'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
  server_ca_generation bigint PRIMARY KEY
    CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  UNIQUE (server_ca_generation, server_ca_bundle_sha256)
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
  manifest_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  manifest_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(manifest_raw) BETWEEN 2 AND 262144),
  https_authority text NOT NULL,
  server_name text NOT NULL,
  alpn text NOT NULL CHECK (alpn = 'http/1.1'),
  server_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_generation bigint NOT NULL,
  client_principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  client_spki_mapping_generation bigint NOT NULL
    CHECK (client_spki_mapping_generation BETWEEN 1 AND 9223372036854775807),
  witness_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  witness_policy_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  prepare_path text NOT NULL CHECK (prepare_path = '/v2/prepare'),
  finalize_path text NOT NULL CHECK (finalize_path = '/v2/finalize'),
  resolve_path text NOT NULL CHECK (resolve_path = '/v2/idempotency-results/resolve'),
  CHECK (
    manifest_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(manifest_raw)
  ),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
      server_ca_generation,
      server_ca_bundle_sha256
    )
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  principal_binding_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_authorization_generation bigint NOT NULL
    CHECK (principal_authorization_generation BETWEEN 1 AND 9223372036854775807),
  allowed_operation text NOT NULL CHECK (allowed_operation IN ('prepare', 'finalize')),
  current_policy_revision bigint NOT NULL
    CHECK (current_policy_revision BETWEEN 1 AND 9223372036854775807),
  current_witness_policy_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_manifest_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
      manifest_sha256
    ),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (principal_id),
  idempotency_key
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  mutation_request_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_request_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(canonical_request_raw) BETWEEN 2 AND 262144),
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  endpoint_manifest_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
      manifest_sha256
    ),
  effect_payload_operation_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  effect_payload_target_aggregate_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  effect_payload_expected_aggregate_version bigint NOT NULL,
  effect_payload_expected_aggregate_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  effect_payload_next_aggregate_version bigint NOT NULL,
  effect_payload_next_aggregate_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, idempotency_key),
  CONSTRAINT effect_payload_expected_version_range
    CHECK (effect_payload_expected_aggregate_version BETWEEN 1 AND 9223372036854775806),
  CONSTRAINT effect_payload_next_version_range
    CHECK (effect_payload_next_aggregate_version BETWEEN 2 AND 9223372036854775807),
  CONSTRAINT effect_payload_version_step
    CHECK (
      effect_payload_next_aggregate_version = effect_payload_expected_aggregate_version + 1
    ),
  CONSTRAINT effect_payload_state_change
    CHECK (
      effect_payload_expected_aggregate_state_sha256 <>
        effect_payload_next_aggregate_state_sha256
    ),
  CHECK (
    mutation_request_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
        operation,
        canonical_request_raw
      )
  )
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (effect_id),
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_request_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(canonical_request_raw) BETWEEN 2 AND 262144),
  endpoint_manifest_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  phase text NOT NULL CHECK (phase = 'RESOLVE_ONLY'),
  canonical_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_intent_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(canonical_intent_raw) BETWEEN 2 AND 393216),
  observed_record_raw bytea,
  observed_record_sha256 text,
  created_at timestamp with time zone NOT NULL DEFAULT pg_catalog.clock_timestamp(),
  UNIQUE (principal_id, idempotency_key),
  UNIQUE (intent_id, effect_id),
  UNIQUE (intent_id, effect_id, principal_id, idempotency_key),
  CHECK (
    mutation_request_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
        operation,
        canonical_request_raw
      )
  ),
  CHECK (
    canonical_intent_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(canonical_intent_raw)
  ),
  CONSTRAINT durable_intents_observed_record_v2 CHECK (
    (observed_record_raw IS NULL AND observed_record_sha256 IS NULL)
    OR (
      observed_record_raw IS NOT NULL
      AND pg_catalog.octet_length(observed_record_raw) BETWEEN 2 AND 262144
      AND observed_record_sha256 =
        w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(observed_record_raw)
    )
  )
);

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2002',
    MESSAGE = pg_catalog.format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._policy_revision_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  IF NEW.principal_id IS DISTINCT FROM OLD.principal_id
     OR NEW.current_policy_revision IS DISTINCT FROM OLD.current_policy_revision + 1 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'policy root revision must advance exactly once';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._effect_revocation_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
DECLARE root_revision bigint;
BEGIN
  IF pg_catalog.current_setting(
       'w2cpay.witness_intent_pg_v2_effect_update',
       true
     ) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'direct effect authorization update is forbidden';
  END IF;
  IF NEW.effect_id IS DISTINCT FROM OLD.effect_id
     OR NEW.intent_id IS DISTINCT FROM OLD.intent_id
     OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
     OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
     OR NEW.state_namespace IS DISTINCT FROM OLD.state_namespace
     OR NEW.operation IS DISTINCT FROM OLD.operation
     OR NEW.mutation_request_sha256 IS DISTINCT FROM OLD.mutation_request_sha256
     OR NEW.canonical_request_raw IS DISTINCT FROM OLD.canonical_request_raw
     OR NEW.endpoint_manifest_sha256 IS DISTINCT FROM OLD.endpoint_manifest_sha256
     OR NEW.effect_payload_operation_id IS DISTINCT FROM OLD.effect_payload_operation_id
     OR NEW.effect_payload_target_aggregate_id IS DISTINCT FROM
       OLD.effect_payload_target_aggregate_id
     OR NEW.effect_payload_expected_aggregate_version IS DISTINCT FROM
       OLD.effect_payload_expected_aggregate_version
     OR NEW.effect_payload_expected_aggregate_state_sha256 IS DISTINCT FROM
       OLD.effect_payload_expected_aggregate_state_sha256
     OR NEW.effect_payload_next_aggregate_version IS DISTINCT FROM
       OLD.effect_payload_next_aggregate_version
     OR NEW.effect_payload_next_aggregate_state_sha256 IS DISTINCT FROM
       OLD.effect_payload_next_aggregate_state_sha256
     OR OLD.active IS NOT TRUE
     OR NEW.active IS NOT FALSE THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'effect authorization identity is immutable';
  END IF;
  SELECT current_policy_revision
  INTO STRICT root_revision
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = NEW.principal_id
  FOR UPDATE;
  IF NEW.policy_revision IS DISTINCT FROM root_revision
     OR NEW.policy_revision <= OLD.policy_revision THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'effect revocation must use current advanced policy root';
  END IF;
  RETURN NEW;
END
$function$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  IF TG_OP <> 'UPDATE'
     OR pg_catalog.current_setting(
       'w2cpay.witness_admission_pin_v2',
       true
     ) IS DISTINCT FROM 'on'
     OR OLD.observed_record_raw IS NOT NULL
     OR OLD.observed_record_sha256 IS NOT NULL
     OR NEW.observed_record_raw IS NULL
     OR NEW.observed_record_sha256 IS NULL
     OR (pg_catalog.to_jsonb(NEW) - 'observed_record_raw' - 'observed_record_sha256')
       IS DISTINCT FROM
       (pg_catalog.to_jsonb(OLD) - 'observed_record_raw' - 'observed_record_sha256') THEN
    RAISE EXCEPTION USING ERRCODE = 'P2202',
      MESSAGE = 'durable intent mutation is not an exact set-once Record pin';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER immutable_server_ca_generations
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_server_ca_generations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER immutable_endpoint_manifests
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_endpoint_manifests
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER no_delete_policy_roots
BEFORE DELETE
ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_policy_roots
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER monotonic_policy_root
BEFORE UPDATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._policy_revision_v2();

CREATE TRIGGER no_delete_effect_authorizations
BEFORE DELETE
ON w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_effect_authorizations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE TRIGGER protected_effect_revocation
BEFORE UPDATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._effect_revocation_v2();

CREATE TRIGGER immutable_durable_intents
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2();

CREATE TRIGGER no_truncate_durable_intents
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea),
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(text, bytea),
  w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2(),
  w2cpay_finality_anchor_witness_intent_pg_v2._policy_revision_v2(),
  w2cpay_finality_anchor_witness_intent_pg_v2._effect_revocation_v2(),
  w2cpay_finality_anchor_witness_intent_pg_v2._durable_intent_pin_guard_v2()
FROM PUBLIC;
