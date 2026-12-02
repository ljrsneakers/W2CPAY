\set ON_ERROR_STOP on

-- ISOLATED, NON-AUTHORIZING CANDIDATE ONLY.
-- Not a production migration; H1 remains open. Runtime roles receive only
-- EXECUTE on the three fixed SECURITY DEFINER entry points below.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_witness_intent_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_intent_pg_v2_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_witness_intent_pg_v2_creator_a') THEN
    CREATE ROLE w2cpay_fa_witness_intent_pg_v2_creator_a LOGIN PASSWORD 'candidate-creator-a-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_witness_intent_pg_v2_creator_b') THEN
    CREATE ROLE w2cpay_fa_witness_intent_pg_v2_creator_b LOGIN PASSWORD 'candidate-creator-b-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_intent_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 AUTHORIZATION w2cpay_fa_witness_intent_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 TO
  w2cpay_fa_witness_intent_pg_v2_creator_a,
  w2cpay_fa_witness_intent_pg_v2_creator_b;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp;

ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 AS text
  CHECK (length(VALUE) BETWEEN 3 AND 128 AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$');
CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$' AND VALUE <> repeat('0', 64));

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
RETURN encode(sha256(raw), 'hex');

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
  operation text,
  raw bytea
) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $fn$
SELECT encode(sha256(
  convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8') ||
  decode('00', 'hex') || convert_to(operation, 'UTF8') ||
  decode('00', 'hex') || raw
), 'hex');
$fn$;

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'CREATOR'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
  server_ca_generation bigint PRIMARY KEY CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  UNIQUE (server_ca_generation, server_ca_bundle_sha256)
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests (
  manifest_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  manifest_raw bytea NOT NULL CHECK (octet_length(manifest_raw) BETWEEN 2 AND 262144),
  https_authority text NOT NULL,
  server_name text NOT NULL,
  alpn text NOT NULL CHECK (alpn = 'http/1.1'),
  server_spki_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_bundle_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_generation bigint NOT NULL,
  client_principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  client_certificate_spki_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  client_spki_mapping_generation bigint NOT NULL
    CHECK (client_spki_mapping_generation BETWEEN 1 AND 9223372036854775807),
  witness_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  witness_policy_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  prepare_path text NOT NULL CHECK (prepare_path = '/v2/prepare'),
  finalize_path text NOT NULL CHECK (finalize_path = '/v2/finalize'),
  resolve_path text NOT NULL CHECK (resolve_path = '/v2/idempotency-results/resolve'),
  CHECK (manifest_sha256 = w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(manifest_raw)),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations(
      server_ca_generation, server_ca_bundle_sha256
    )
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  state_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  principal_binding_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_authorization_generation bigint NOT NULL
    CHECK (principal_authorization_generation BETWEEN 1 AND 9223372036854775807),
  allowed_operation text NOT NULL CHECK (allowed_operation IN ('prepare', 'finalize')),
  current_policy_revision bigint NOT NULL CHECK (current_policy_revision BETWEEN 1 AND 9223372036854775807),
  current_witness_policy_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_manifest_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(manifest_sha256),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations (
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(principal_id),
  idempotency_key w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_request_raw bytea NOT NULL CHECK (octet_length(canonical_request_raw) BETWEEN 2 AND 262144),
  policy_revision bigint NOT NULL CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  endpoint_manifest_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(manifest_sha256),
  effect_payload_operation_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  effect_payload_target_aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  effect_payload_expected_aggregate_version bigint NOT NULL,
  effect_payload_expected_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  effect_payload_next_aggregate_version bigint NOT NULL,
  effect_payload_next_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, idempotency_key),
  CONSTRAINT effect_payload_expected_version_range
    CHECK (effect_payload_expected_aggregate_version BETWEEN 1 AND 9223372036854775806),
  CONSTRAINT effect_payload_next_version_range
    CHECK (effect_payload_next_aggregate_version BETWEEN 2 AND 9223372036854775807),
  CONSTRAINT effect_payload_version_step
    CHECK (effect_payload_next_aggregate_version = effect_payload_expected_aggregate_version + 1),
  CONSTRAINT effect_payload_state_change
    CHECK (effect_payload_expected_aggregate_state_sha256 <> effect_payload_next_aggregate_state_sha256),
  CHECK (mutation_request_sha256 =
    w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(operation, canonical_request_raw))
);

CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(effect_id),
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_request_raw bytea NOT NULL CHECK (octet_length(canonical_request_raw) BETWEEN 2 AND 262144),
  endpoint_manifest_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  phase text NOT NULL CHECK (phase = 'RESOLVE_ONLY'),
  canonical_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_intent_raw bytea NOT NULL CHECK (octet_length(canonical_intent_raw) BETWEEN 2 AND 393216),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (principal_id, idempotency_key),
  CHECK (mutation_request_sha256 =
    w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(operation, canonical_request_raw)),
  CHECK (canonical_intent_sha256 =
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(canonical_intent_raw))
);

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$fn$;

CREATE TRIGGER immutable_server_ca_generations
  BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();
CREATE TRIGGER immutable_endpoint_manifests
  BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();
CREATE TRIGGER immutable_durable_intents
  BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();
CREATE TRIGGER no_delete_policy_roots
  BEFORE DELETE ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();
CREATE TRIGGER no_delete_effect_authorizations
  BEFORE DELETE ON w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._deny_change_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._policy_revision_v2() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
BEGIN
  IF NEW.principal_id IS DISTINCT FROM OLD.principal_id OR
     NEW.current_policy_revision IS DISTINCT FROM OLD.current_policy_revision + 1 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'policy root revision must advance exactly once';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE TRIGGER monotonic_policy_root
  BEFORE UPDATE ON w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._policy_revision_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._effect_revocation_v2() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE root_revision bigint;
BEGIN
  IF current_setting('w2cpay.witness_intent_pg_v2_effect_update', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'direct effect authorization update is forbidden';
  END IF;
  IF NEW.effect_id IS DISTINCT FROM OLD.effect_id OR NEW.intent_id IS DISTINCT FROM OLD.intent_id OR
     NEW.principal_id IS DISTINCT FROM OLD.principal_id OR
     NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR
     NEW.state_namespace IS DISTINCT FROM OLD.state_namespace OR NEW.operation IS DISTINCT FROM OLD.operation OR
     NEW.mutation_request_sha256 IS DISTINCT FROM OLD.mutation_request_sha256 OR
     NEW.canonical_request_raw IS DISTINCT FROM OLD.canonical_request_raw OR
     NEW.endpoint_manifest_sha256 IS DISTINCT FROM OLD.endpoint_manifest_sha256 OR
     NEW.effect_payload_operation_id IS DISTINCT FROM OLD.effect_payload_operation_id OR
     NEW.effect_payload_target_aggregate_id IS DISTINCT FROM OLD.effect_payload_target_aggregate_id OR
     NEW.effect_payload_expected_aggregate_version IS DISTINCT FROM OLD.effect_payload_expected_aggregate_version OR
     NEW.effect_payload_expected_aggregate_state_sha256 IS DISTINCT FROM OLD.effect_payload_expected_aggregate_state_sha256 OR
     NEW.effect_payload_next_aggregate_version IS DISTINCT FROM OLD.effect_payload_next_aggregate_version OR
     NEW.effect_payload_next_aggregate_state_sha256 IS DISTINCT FROM OLD.effect_payload_next_aggregate_state_sha256 OR
     OLD.active IS NOT TRUE OR NEW.active IS NOT FALSE THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'effect authorization identity is immutable';
  END IF;
  SELECT current_policy_revision INTO STRICT root_revision
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = NEW.principal_id FOR UPDATE;
  IF NEW.policy_revision IS DISTINCT FROM root_revision OR NEW.policy_revision <= OLD.policy_revision THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'effect revocation must use current advanced policy root';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE TRIGGER protected_effect_revocation
  BEFORE UPDATE ON w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._effect_revocation_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(
  expected_principal text,
  expected_effect_id text,
  expected_policy_revision bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE current_revision bigint;
DECLARE next_revision bigint;
BEGIN
  SELECT current_policy_revision INTO current_revision
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = expected_principal FOR UPDATE;
  IF NOT FOUND OR current_revision IS DISTINCT FROM expected_policy_revision OR
     current_revision >= 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'policy revision conflict';
  END IF;
  next_revision := current_revision + 1;
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  SET current_policy_revision = next_revision
  WHERE principal_id = expected_principal;
  PERFORM set_config('w2cpay.witness_intent_pg_v2_effect_update', 'on', true);
  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  SET active = false, policy_revision = next_revision
  WHERE effect_id = expected_effect_id AND principal_id = expected_principal AND active;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'active effect authorization missing';
  END IF;
  PERFORM set_config('w2cpay.witness_intent_pg_v2_effect_update', 'off', true);
  RETURN true;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._json_object_v2(raw bytea, label text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE value jsonb;
BEGIN
  BEGIN
    value := convert_from(raw, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = label || ' JSON is invalid';
  END;
  IF jsonb_typeof(value) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = label || ' must be an object';
  END IF;
  RETURN value;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._base64url_decode_v2(value text) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE translated text;
DECLARE remainder integer;
BEGIN
  IF value = '' OR value !~ '^[A-Za-z0-9_-]+$' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid base64url';
  END IF;
  remainder := length(value) % 4;
  IF remainder = 1 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid base64url length';
  END IF;
  translated := translate(value, '-_', '+/');
  IF remainder > 0 THEN
    translated := translated || repeat('=', 4 - remainder);
  END IF;
  BEGIN
    RETURN decode(translated, 'base64');
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid base64url encoding';
  END;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._assert_runtime_v2(
  expected_principal text,
  expected_mode text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE binding w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings%ROWTYPE;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' OR expected_mode IS DISTINCT FROM 'CREATOR' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'invalid intent creation transaction mode';
  END IF;
  SELECT * INTO binding
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT FOUND OR NOT binding.active OR binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'runtime binding mismatch';
  END IF;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
  intent_id text,
  effect_id text,
  principal_id text,
  idempotency_key text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE lock_ids bigint[];
DECLARE lock_id bigint;
BEGIN
  lock_ids := ARRAY[
    hashtextextended('intent:' || length(intent_id)::text || ':' || intent_id, 771771::bigint),
    hashtextextended('effect:' || length(effect_id)::text || ':' || effect_id, 771772::bigint),
    hashtextextended('request:' || length(principal_id)::text || ':' || principal_id || ':' ||
      length(idempotency_key)::text || ':' || idempotency_key, 771773::bigint)
  ];
  FOR lock_id IN
    SELECT DISTINCT lock_value
    FROM unnest(lock_ids) AS locked(lock_value)
    ORDER BY lock_value
  LOOP
    PERFORM pg_advisory_xact_lock(lock_id);
  END LOOP;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(
  expected_principal text,
  expected_mode text,
  intent_id text,
  effect_id text,
  idempotency_key text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
BEGIN
  PERFORM set_config('synchronous_commit', 'on', true);
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  IF intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR effect_id !~ '^[0-9a-f]{64}$' OR
     effect_id = repeat('0', 64) OR idempotency_key !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid creation identity';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    intent_id, effect_id, expected_principal, idempotency_key
  );
  RETURN true;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.load_current_authority_v2(
  expected_principal text,
  expected_mode text,
  requested_intent_id text,
  requested_effect_id text,
  requested_state_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_principal_binding_sha256 text,
  requested_mutation_request_sha256 text,
  requested_canonical_request_raw bytea
) RETURNS TABLE (
  principal_id text,
  authorized_effect_id text,
  state_namespace text,
  principal_binding_sha256 text,
  allowed_operation text,
  authorized_idempotency_key text,
  authorized_mutation_request_sha256 text,
  current_policy_revision bigint,
  current_witness_policy_sha256 text,
  https_authority text,
  server_name text,
  alpn text,
  server_spki_sha256 text,
  server_ca_bundle_sha256 text,
  server_ca_generation bigint,
  client_principal_id text,
  client_certificate_spki_sha256 text,
  client_spki_mapping_generation bigint,
  witness_namespace text,
  witness_policy_sha256 text,
  prepare_path text,
  finalize_path text,
  resolve_path text,
  manifest_raw bytea,
  manifest_sha256 text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id, requested_effect_id, expected_principal, requested_idempotency_key
  );
  SELECT * INTO root FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE policy_roots.principal_id = expected_principal FOR UPDATE;
  IF NOT FOUND OR NOT root.active THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'protected policy root unavailable';
  END IF;
  IF root.state_namespace IS DISTINCT FROM requested_state_namespace OR
     root.principal_binding_sha256 IS DISTINCT FROM requested_principal_binding_sha256 OR
     root.allowed_operation IS DISTINCT FROM requested_operation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'protected policy binding conflict';
  END IF;
  SELECT * INTO effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_authorizations.effect_id = requested_effect_id FOR UPDATE;
  IF NOT FOUND OR NOT effect.active THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'protected effect authorization unavailable';
  END IF;
  IF effect.intent_id IS DISTINCT FROM requested_intent_id OR effect.principal_id IS DISTINCT FROM expected_principal OR
     effect.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     effect.state_namespace IS DISTINCT FROM requested_state_namespace OR
     effect.operation IS DISTINCT FROM requested_operation OR
     effect.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     effect.canonical_request_raw IS DISTINCT FROM requested_canonical_request_raw OR
     effect.policy_revision IS DISTINCT FROM root.current_policy_revision OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM root.endpoint_manifest_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'protected effect binding conflict';
  END IF;
  IF requested_mutation_request_sha256 IS DISTINCT FROM
     w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
       requested_operation, requested_canonical_request_raw
     ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'request digest invariant failed';
  END IF;
  SELECT * INTO manifest FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  WHERE endpoint_manifests.manifest_sha256 = root.endpoint_manifest_sha256 FOR SHARE;
  IF NOT FOUND OR manifest.manifest_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(manifest.manifest_raw) OR
     manifest.client_principal_id IS DISTINCT FROM expected_principal OR
     manifest.witness_namespace IS DISTINCT FROM root.state_namespace OR
     manifest.witness_policy_sha256 IS DISTINCT FROM root.current_witness_policy_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'endpoint manifest invariant failed';
  END IF;
  RETURN QUERY SELECT
    root.principal_id::text, effect.effect_id::text, root.state_namespace::text,
    root.principal_binding_sha256::text, root.allowed_operation,
    effect.idempotency_key::text, effect.mutation_request_sha256::text,
    root.current_policy_revision, root.current_witness_policy_sha256::text,
    manifest.https_authority, manifest.server_name, manifest.alpn,
    manifest.server_spki_sha256::text, manifest.server_ca_bundle_sha256::text,
    manifest.server_ca_generation, manifest.client_principal_id::text,
    manifest.client_certificate_spki_sha256::text, manifest.client_spki_mapping_generation,
    manifest.witness_namespace::text, manifest.witness_policy_sha256::text,
    manifest.prepare_path, manifest.finalize_path, manifest.resolve_path,
    manifest.manifest_raw, manifest.manifest_sha256::text;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(
  value w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE document jsonb;
BEGIN
  document := w2cpay_finality_anchor_witness_intent_pg_v2._json_object_v2(
    value.canonical_intent_raw, 'durable intent'
  );
  IF value.phase IS DISTINCT FROM 'RESOLVE_ONLY' OR
     value.mutation_request_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
         value.operation, value.canonical_request_raw
       ) OR
     value.canonical_intent_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(value.canonical_intent_raw) OR
     document ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-witness-intent.v2' OR
     document ->> 'phase' IS DISTINCT FROM value.phase OR
     document ->> 'intent_id' IS DISTINCT FROM value.intent_id OR
     document ->> 'effect_id' IS DISTINCT FROM value.effect_id OR
     document ->> 'principal_id' IS DISTINCT FROM value.principal_id OR
     document ->> 'state_namespace' IS DISTINCT FROM value.state_namespace OR
     document ->> 'operation' IS DISTINCT FROM value.operation OR
     document ->> 'idempotency_key' IS DISTINCT FROM value.idempotency_key OR
     document ->> 'mutation_request_sha256' IS DISTINCT FROM value.mutation_request_sha256 OR
     document ->> 'witness_endpoint_manifest_sha256' IS DISTINCT FROM value.endpoint_manifest_sha256 OR
     (document ->> 'witness_policy_revision')::bigint IS DISTINCT FROM value.policy_revision OR
     w2cpay_finality_anchor_witness_intent_pg_v2._base64url_decode_v2(
       document ->> 'mutation_request_base64'
     ) IS DISTINCT FROM value.canonical_request_raw THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'durable intent row invariant failed';
  END IF;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.insert_or_load_resolve_only_v2(
  expected_principal text,
  expected_mode text,
  requested_intent_id text,
  requested_effect_id text,
  requested_state_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_principal_binding_sha256 text,
  requested_mutation_request_sha256 text,
  requested_canonical_request_raw bytea,
  requested_endpoint_manifest_sha256 text,
  requested_policy_revision bigint,
  requested_phase text,
  requested_canonical_intent_sha256 text,
  requested_canonical_intent_raw bytea
) RETURNS TABLE(disposition text, canonical_intent_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_witness_intent_pg_v2, pg_temp
AS $fn$
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE found_intent boolean;
DECLARE found_effect boolean;
DECLARE found_request boolean;
DECLARE document jsonb;
DECLARE authority_policy_revision bigint;
DECLARE authority_manifest_sha256 text;
BEGIN
  SELECT authority.current_policy_revision, authority.manifest_sha256
  INTO authority_policy_revision, authority_manifest_sha256
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.load_current_authority_v2(
    expected_principal, expected_mode, requested_intent_id, requested_effect_id,
    requested_state_namespace, requested_operation, requested_idempotency_key,
    requested_principal_binding_sha256, requested_mutation_request_sha256,
    requested_canonical_request_raw
  ) AS authority;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'authority revalidation returned no row';
  END IF;
  IF requested_phase IS DISTINCT FROM 'RESOLVE_ONLY' OR
     requested_policy_revision IS DISTINCT FROM authority_policy_revision OR
     requested_endpoint_manifest_sha256 IS DISTINCT FROM authority_manifest_sha256 OR
     octet_length(requested_canonical_request_raw) NOT BETWEEN 2 AND 262144 OR
     octet_length(requested_canonical_intent_raw) NOT BETWEEN 2 AND 393216 OR
     requested_mutation_request_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
         requested_operation, requested_canonical_request_raw
       ) OR
     requested_canonical_intent_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_canonical_intent_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'candidate durable intent invariant failed';
  END IF;
  document := w2cpay_finality_anchor_witness_intent_pg_v2._json_object_v2(
    requested_canonical_intent_raw, 'candidate durable intent'
  );
  IF document ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-witness-intent.v2' OR
     document ->> 'phase' IS DISTINCT FROM requested_phase OR
     document ->> 'intent_id' IS DISTINCT FROM requested_intent_id OR
     document ->> 'effect_id' IS DISTINCT FROM requested_effect_id OR
     document ->> 'principal_id' IS DISTINCT FROM expected_principal OR
     document ->> 'state_namespace' IS DISTINCT FROM requested_state_namespace OR
     document ->> 'operation' IS DISTINCT FROM requested_operation OR
     document ->> 'idempotency_key' IS DISTINCT FROM requested_idempotency_key OR
     document ->> 'mutation_request_sha256' IS DISTINCT FROM requested_mutation_request_sha256 OR
     document ->> 'witness_endpoint_manifest_sha256' IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     (document ->> 'witness_policy_revision')::bigint IS DISTINCT FROM requested_policy_revision OR
     w2cpay_finality_anchor_witness_intent_pg_v2._base64url_decode_v2(
       document ->> 'mutation_request_base64'
     ) IS DISTINCT FROM requested_canonical_request_raw THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'candidate canonical intent binding failed';
  END IF;

  SELECT * INTO by_intent FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.intent_id = requested_intent_id FOR UPDATE;
  found_intent := FOUND;
  SELECT * INTO by_effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.effect_id = requested_effect_id FOR UPDATE;
  found_effect := FOUND;
  SELECT * INTO by_request FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.principal_id = expected_principal AND
        durable_intents.idempotency_key = requested_idempotency_key FOR UPDATE;
  found_request := FOUND;

  IF NOT found_intent AND NOT found_effect AND NOT found_request THEN
    INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(
      intent_id, effect_id, principal_id, state_namespace, operation, idempotency_key,
      mutation_request_sha256, canonical_request_raw, endpoint_manifest_sha256,
      policy_revision, phase, canonical_intent_sha256, canonical_intent_raw
    ) VALUES (
      requested_intent_id, requested_effect_id, expected_principal, requested_state_namespace,
      requested_operation, requested_idempotency_key, requested_mutation_request_sha256,
      requested_canonical_request_raw, requested_endpoint_manifest_sha256,
      requested_policy_revision, requested_phase, requested_canonical_intent_sha256,
      requested_canonical_intent_raw
    );
    RETURN QUERY SELECT 'KNOWN_NEW_INSERT'::text, requested_canonical_intent_raw;
    RETURN;
  END IF;

  IF found_intent THEN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_intent);
  END IF;
  IF found_effect THEN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_effect);
  END IF;
  IF found_request THEN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_request);
  END IF;
  IF NOT found_intent OR NOT found_effect OR NOT found_request OR
     by_intent.intent_id IS DISTINCT FROM by_effect.intent_id OR
     by_intent.intent_id IS DISTINCT FROM by_request.intent_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'complete durable association conflict';
  END IF;
  IF by_intent.intent_id IS DISTINCT FROM requested_intent_id OR
     by_intent.effect_id IS DISTINCT FROM requested_effect_id OR
     by_intent.principal_id IS DISTINCT FROM expected_principal OR
     by_intent.state_namespace IS DISTINCT FROM requested_state_namespace OR
     by_intent.operation IS DISTINCT FROM requested_operation OR
     by_intent.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     by_intent.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     by_intent.canonical_request_raw IS DISTINCT FROM requested_canonical_request_raw OR
     by_intent.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     by_intent.policy_revision IS DISTINCT FROM requested_policy_revision OR
     by_intent.phase IS DISTINCT FROM requested_phase OR
     by_intent.canonical_intent_sha256 IS DISTINCT FROM requested_canonical_intent_sha256 OR
     by_intent.canonical_intent_raw IS DISTINCT FROM requested_canonical_intent_raw THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'exact durable intent conflict';
  END IF;
  RETURN QUERY SELECT 'EXACT_EXISTING'::text, by_intent.canonical_intent_raw;
END
$fn$;

-- Candidate-only protected fixtures. No production provisioning path exists.
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings(
  database_role, principal_id, runtime_mode
) VALUES
  ('w2cpay_fa_witness_intent_pg_v2_creator_a', 'principal.candidate', 'CREATOR'),
  ('w2cpay_fa_witness_intent_pg_v2_creator_b', 'principal.other', 'CREATOR');

INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations(
  server_ca_generation, server_ca_bundle_sha256
) VALUES (7, repeat('2', 64));

WITH manifests(principal_id, state_namespace, client_spki) AS (
  VALUES
    ('principal.candidate', 'namespace.candidate', repeat('3', 64)),
    ('principal.other', 'namespace.other', repeat('4', 64))
), documents AS (
  SELECT principal_id, state_namespace, convert_to(
    '{"schema":"w2cpay.finality-anchor-witness-endpoint-manifest.v2",' ||
    '"https_authority":"witness.example:443","server_name":"witness.example","alpn":"http/1.1",' ||
    '"server_spki_sha256":"' || repeat('1', 64) || '","server_ca_bundle_sha256":"' || repeat('2', 64) || '",' ||
    '"server_ca_generation":7,"client_principal_id":"' || principal_id || '",' ||
    '"client_certificate_spki_sha256":"' || client_spki || '","client_spki_mapping_generation":8,' ||
    '"witness_namespace":"' || state_namespace || '","witness_policy_sha256":"' || repeat('9', 64) || '",' ||
    '"prepare_path":"/v2/prepare","finalize_path":"/v2/finalize",' ||
    '"resolve_path":"/v2/idempotency-results/resolve"}', 'UTF8'
  ) AS raw, client_spki
  FROM manifests
), inserted AS (
  INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(
    manifest_sha256, manifest_raw, https_authority, server_name, alpn,
    server_spki_sha256, server_ca_bundle_sha256, server_ca_generation,
    client_principal_id, client_certificate_spki_sha256, client_spki_mapping_generation,
    witness_namespace, witness_policy_sha256, prepare_path, finalize_path, resolve_path
  )
  SELECT encode(sha256(raw), 'hex'), raw, 'witness.example:443', 'witness.example', 'http/1.1',
    repeat('1', 64), repeat('2', 64), 7, principal_id, client_spki, 8,
    state_namespace, repeat('9', 64), '/v2/prepare', '/v2/finalize',
    '/v2/idempotency-results/resolve'
  FROM documents
  RETURNING manifest_sha256, client_principal_id
)
INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(
  principal_id, state_namespace, principal_binding_sha256,
  principal_authorization_generation, allowed_operation, current_policy_revision,
  current_witness_policy_sha256, endpoint_manifest_sha256
)
SELECT client_principal_id,
  CASE client_principal_id WHEN 'principal.candidate' THEN 'namespace.candidate' ELSE 'namespace.other' END,
  CASE client_principal_id WHEN 'principal.candidate' THEN repeat('b', 64) ELSE repeat('c', 64) END,
  5, 'prepare', CASE client_principal_id WHEN 'principal.candidate' THEN 19 ELSE 23 END,
  repeat('9', 64), manifest_sha256
FROM inserted;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM
  w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM
  w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM
  w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;

GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(
  text, text, text, text, text
) TO w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.load_current_authority_v2(
  text, text, text, text, text, text, text, text, text, bytea
) TO w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.insert_or_load_resolve_only_v2(
  text, text, text, text, text, text, text, text, text, bytea, text, bigint, text, text, bytea
) TO w2cpay_fa_witness_intent_pg_v2_creator_a, w2cpay_fa_witness_intent_pg_v2_creator_b;

RESET ROLE;
RESET search_path;
