BEGIN;

-- Schema56 installs the authority foundation only. These purpose-specific
-- identities are deliberately NOLOGIN and receive no runtime capability here.
RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '30s';
SET LOCAL statement_timeout = '5min';

DO $schema56_preflight$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login',
      'w2cpay_fa_exact_pg_v2_owner'
    )
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace
    WHERE nspname IN (
      'w2cpay_finality_anchor_witness_intent_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
      'w2cpay_finality_anchor_witness_admission_pg_v2',
      'w2cpay_finality_anchor_witness_workflow_authority_pg_v2',
      'w2cpay_finality_anchor_exact_ledger_pg_v2'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 authority identity or namespace already exists';
  END IF;
  IF pg_catalog.to_regprocedure(
       'payments.assert_v28_invoice_funding_v1()'
     ) IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 requires the Schema55 V28 repair base';
  END IF;
END
$schema56_preflight$;

CREATE ROLE w2cpay_fa_admission_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_fence_consumption_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_exact_paid_workflow_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
ALTER ROLE w2cpay_fa_admission_login SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_fence_consumption_login SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_exact_paid_workflow_login SET search_path = pg_catalog;

-- BEGIN SOURCE schema56_authority_identity_foundation_v1.sql
-- Schema56 source unit: authority owner identities and empty schemas.
-- This source creates no LOGIN, runtime binding, function, table, fixture, or
-- grant. The complete 000056 migration must install this unit before creating
-- the reviewed authority relations and owner-only entry functions.

SET LOCAL search_path = pg_catalog;

DO $assert_authority_identities_absent$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles
    WHERE rolname IN (
      'w2cpay_fa_intent_owner',
      'w2cpay_fa_dispatch_owner',
      'w2cpay_fa_fence_owner',
      'w2cpay_fa_admission_owner',
      'w2cpay_fa_workflow_owner'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='a Schema56 authority owner identity already exists';
  END IF;
END
$assert_authority_identities_absent$;

CREATE ROLE w2cpay_fa_intent_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_dispatch_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_fence_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_admission_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_workflow_owner
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;

ALTER ROLE w2cpay_fa_intent_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_dispatch_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_fence_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_admission_owner SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_workflow_owner SET search_path = pg_catalog;

CREATE SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  AUTHORIZATION w2cpay_fa_intent_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  AUTHORIZATION w2cpay_fa_dispatch_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  AUTHORIZATION w2cpay_fa_fence_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  AUTHORIZATION w2cpay_fa_admission_owner;
CREATE SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  AUTHORIZATION w2cpay_fa_workflow_owner;

REVOKE ALL ON SCHEMA
  w2cpay_finality_anchor_witness_intent_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_pg_v2,
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2,
  w2cpay_finality_anchor_witness_admission_pg_v2,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_intent_owner
  IN SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_dispatch_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_fence_owner
  IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_admission_owner
  IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_fa_workflow_owner
  IN SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- END SOURCE schema56_authority_identity_foundation_v1.sql

-- BEGIN SOURCE schema56_pgcrypto_owner_dependencies_v1.sql
-- Schema56 source unit: exact external routine dependencies for NOLOGIN
-- authority owners. Runtime identities receive no privilege in this unit.

RESET ROLE;
SET LOCAL search_path = pg_catalog;

-- Authority relations and owner routines execute pinned SHA-256 expressions
-- via pgcrypto's public.digest(bytea,text). Some Dispatch, Fence, and
-- Admission constraints enter the Intent hash routine as the invoking owner.
-- The exact-paid money path also enters existing payment routines owned by
-- w2cpay_state_owner and table triggers owned by w2cpay_table_owner after
-- PUBLIC access is removed, so those NOLOGIN owners retain the same exact
-- dependency. Runtime LOGIN identities receive none.
GRANT USAGE ON SCHEMA public
TO w2cpay_state_owner, w2cpay_table_owner,
   w2cpay_fa_intent_owner, w2cpay_fa_dispatch_owner,
   w2cpay_fa_fence_owner, w2cpay_fa_admission_owner,
   w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION public.digest(bytea, text)
TO w2cpay_state_owner, w2cpay_table_owner,
   w2cpay_fa_intent_owner, w2cpay_fa_dispatch_owner,
   w2cpay_fa_fence_owner, w2cpay_fa_admission_owner,
   w2cpay_fa_workflow_owner;

-- END SOURCE schema56_pgcrypto_owner_dependencies_v1.sql

-- BEGIN SOURCE schema56_intent_core_types_v1.sql
-- Schema56 source unit: shared authority identifier and digest domains.
-- It must be installed after schema56_authority_identity_foundation_v1.sql in
-- the same migration transaction. It creates no runtime grant or data row.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_intent_owner;

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 AS text
  CHECK (
    pg_catalog.length(VALUE) BETWEEN 3 AND 128
    AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$'
  );

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');

CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 AS text
  CHECK (
    VALUE ~ '^[0-9a-f]{64}$'
    AND VALUE <> pg_catalog.repeat('0', 64)
  );

REVOKE ALL ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_workflow_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_workflow_owner;

-- END SOURCE schema56_intent_core_types_v1.sql

-- BEGIN SOURCE schema56_intent_authority_relations_v1.sql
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

-- END SOURCE schema56_intent_authority_relations_v1.sql

-- BEGIN SOURCE schema56_intent_owner_entries_v1.sql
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

-- END SOURCE schema56_intent_owner_entries_v1.sql

-- BEGIN SOURCE schema56_dispatch_authority_relations_v1.sql
-- Schema56 source unit: owner-only endpoint dispatch authority relations.
-- It must be installed after schema56_intent_authority_relations_v1.sql in the
-- same migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

-- Only the dispatch owner receives the cross-owner dependencies needed to own
-- its foreign keys and validate immutable material. LOGIN roles receive none.
SET LOCAL ROLE w2cpay_fa_intent_owner;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_dispatch_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_dispatch_owner;

GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations,
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
TO w2cpay_fa_dispatch_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
TO w2cpay_fa_dispatch_owner;

SET LOCAL ROLE w2cpay_fa_dispatch_owner;

CREATE DOMAIN w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2
AS text
CHECK (
  pg_catalog.length(VALUE) BETWEEN 3 AND 256
  AND VALUE ~ '^[a-z0-9][a-z0-9._-]+$'
);

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
  certificate_chain bytea[]
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
DECLARE certificate_der bytea;
DECLARE total_bytes bigint := 0;
BEGIN
  IF pg_catalog.array_ndims(certificate_chain) IS DISTINCT FROM 1
     OR pg_catalog.cardinality(certificate_chain) NOT BETWEEN 1 AND 16
     OR pg_catalog.array_position(certificate_chain, NULL::bytea) IS NOT NULL THEN
    RETURN false;
  END IF;
  FOREACH certificate_der IN ARRAY certificate_chain LOOP
    IF pg_catalog.octet_length(certificate_der) NOT BETWEEN 1 AND 262144 THEN
      RETURN false;
    END IF;
    total_bytes := total_bytes + pg_catalog.octet_length(certificate_der);
    IF total_bytes > 262144 THEN
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
END
$function$;

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'DISPATCHER'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
  server_ca_generation bigint NOT NULL
    CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_server_ca_bundle_raw bytea NOT NULL
    CHECK (
      pg_catalog.octet_length(canonical_server_ca_bundle_raw) BETWEEN 2 AND 262144
    ),
  PRIMARY KEY (server_ca_generation, server_ca_bundle_sha256),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations (
      server_ca_generation,
      server_ca_bundle_sha256
    ),
  CHECK (
    server_ca_bundle_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        canonical_server_ca_bundle_raw
      )
  )
);

CREATE TABLE
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  client_certificate_chain_der bytea[] NOT NULL
    CHECK (
      w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
        client_certificate_chain_der
      )
    ),
  credential_locator
    w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2 NOT NULL UNIQUE,
  PRIMARY KEY (principal_id, mapping_generation, client_certificate_spki_sha256),
  FOREIGN KEY (principal_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots (principal_id)
);

CREATE TABLE
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  active boolean NOT NULL DEFAULT true,
  FOREIGN KEY (principal_id, mapping_generation, client_certificate_spki_sha256)
    REFERENCES
      w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
        principal_id,
        mapping_generation,
        client_certificate_spki_sha256
      )
);

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2()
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

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  IF TG_OP <> 'UPDATE'
     OR pg_catalog.current_setting(
       'w2cpay.witness_credential_rotation_pg_v2',
       true
     ) IS DISTINCT FROM 'on'
     OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
     OR OLD.active IS NOT TRUE
     OR NEW.active IS NOT TRUE
     OR NEW.mapping_generation <= OLD.mapping_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302',
      MESSAGE = 'direct client mapping change is forbidden';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER immutable_server_ca_materials
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_server_ca_materials
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER immutable_client_credential_generations
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER no_truncate_client_credential_generations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE TRIGGER protected_current_client_spki_mappings
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FOR EACH ROW
EXECUTE FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2();

CREATE TRIGGER no_truncate_current_client_spki_mappings
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

REVOKE ALL ON DOMAIN
  w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2
FROM PUBLIC;

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(bytea[]),
  w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2(),
  w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
FROM PUBLIC;

-- END SOURCE schema56_dispatch_authority_relations_v1.sql

-- BEGIN SOURCE schema56_dispatch_owner_entries_v1.sql
-- Schema56 source unit: protected Dispatch owner-to-owner endpoint projection.
-- Install after Intent owner entries and Dispatch relations. It exposes no
-- runtime LOGIN surface and performs no write.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_dispatch_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(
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
  manifest_sha256 text,
  canonical_server_ca_bundle_raw bytea,
  credential_locator text,
  mapping_principal_id text,
  mapping_generation bigint,
  mapping_client_spki_sha256 text,
  client_certificate_chain_der bytea[]
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE authority record;
DECLARE ca_material
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials%ROWTYPE;
DECLARE current_mapping
  w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings%ROWTYPE;
DECLARE credential
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations%ROWTYPE;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_intent_pg_v2._dispatch_authority_source_v2(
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

  SELECT * INTO STRICT ca_material
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials AS c
  WHERE c.server_ca_generation = authority.server_ca_generation
    AND c.server_ca_bundle_sha256 = authority.server_ca_bundle_sha256
  FOR SHARE;
  SELECT * INTO STRICT current_mapping
  FROM
    w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings AS m
  WHERE m.principal_id = requested_principal_id
  FOR SHARE;
  SELECT * INTO STRICT credential
  FROM
    w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations AS g
  WHERE g.principal_id = current_mapping.principal_id
    AND g.mapping_generation = current_mapping.mapping_generation
    AND g.client_certificate_spki_sha256 =
      current_mapping.client_certificate_spki_sha256
  FOR SHARE;

  IF ca_material.server_ca_bundle_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
         ca_material.canonical_server_ca_bundle_raw
       )
     OR current_mapping.active IS NOT TRUE
     OR current_mapping.mapping_generation IS DISTINCT FROM
          authority.client_spki_mapping_generation
     OR current_mapping.client_certificate_spki_sha256 IS DISTINCT FROM
          authority.client_certificate_spki_sha256
     OR credential.principal_id IS DISTINCT FROM requested_principal_id
     OR NOT
       w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
         credential.client_certificate_chain_der
       ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002',
      MESSAGE = 'current endpoint material conflict';
  END IF;

  RETURN QUERY SELECT
    authority.durable_intent_sha256,
    authority.intent_id,
    authority.effect_id,
    authority.principal_id,
    authority.witness_namespace,
    authority.operation,
    authority.idempotency_key,
    authority.mutation_request_sha256,
    authority.endpoint_manifest_sha256,
    authority.policy_revision,
    authority.canonical_intent_raw,
    authority.canonical_request_raw,
    authority.current_witness_policy_sha256,
    authority.current_principal_binding_sha256,
    authority.https_authority,
    authority.server_name,
    authority.alpn,
    authority.server_spki_sha256,
    authority.server_ca_bundle_sha256,
    authority.server_ca_generation,
    authority.client_principal_id,
    authority.client_certificate_spki_sha256,
    authority.client_spki_mapping_generation,
    authority.manifest_witness_namespace,
    authority.manifest_witness_policy_sha256,
    authority.prepare_path,
    authority.finalize_path,
    authority.resolve_path,
    authority.manifest_raw,
    authority.manifest_sha256,
    ca_material.canonical_server_ca_bundle_raw,
    credential.credential_locator::text,
    current_mapping.principal_id::text,
    current_mapping.mapping_generation,
    current_mapping.client_certificate_spki_sha256::text,
    credential.client_certificate_chain_der;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(text, text, text, text, text, text, text, text, text, bigint)
FROM PUBLIC;

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_dispatch_pg_v2
TO w2cpay_fa_fence_owner, w2cpay_fa_workflow_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._v28_exact_paid_current_endpoint_source_v1(text, text, text, text, text, text, text, text, text, bigint)
TO w2cpay_fa_fence_owner, w2cpay_fa_workflow_owner;

-- END SOURCE schema56_dispatch_owner_entries_v1.sql

-- BEGIN SOURCE schema56_fence_authority_relations_v1.sql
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

-- END SOURCE schema56_fence_authority_relations_v1.sql

-- BEGIN SOURCE schema56_admission_authority_relations_v1.sql
-- Schema56 source unit: owner-only consumption admission authority relations.
-- It must be installed after schema56_intent_authority_relations_v1.sql in the
-- same migration transaction. It creates no fixture row or runtime grant.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_intent_owner;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
TO w2cpay_fa_admission_owner;

GRANT USAGE ON DOMAIN
  w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2,
  w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2
TO w2cpay_fa_admission_owner;

GRANT REFERENCES ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
TO w2cpay_fa_admission_owner;

-- The Admission runtime facade validates and locks the immutable Intent facts
-- before it composes the exact ledger mutation. These are read-only owner
-- dependencies; the Admission owner receives no Intent write privilege.
GRANT SELECT ON TABLE
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
TO w2cpay_fa_admission_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
TO w2cpay_fa_admission_owner;

SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'ADMISSION'),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, runtime_mode)
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  durable_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  locked_intent_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_policy_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  record_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(record_raw) BETWEEN 2 AND 262144),
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  verified_at timestamp with time zone NOT NULL,
  valid_through timestamp with time zone NOT NULL,
  admitted_at timestamp with time zone NOT NULL,
  outcome_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (principal_id, idempotency_key),
  UNIQUE (intent_id, state_namespace, record_sha256),
  UNIQUE (intent_id, effect_id, record_sha256, policy_revision),
  UNIQUE (intent_id, effect_id, record_sha256, outcome_sha256),
  FOREIGN KEY (intent_id, effect_id, principal_id, idempotency_key)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      intent_id,
      effect_id,
      principal_id,
      idempotency_key
    )
    ON DELETE RESTRICT,
  CHECK (
    record_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(record_raw)
  ),
  CHECK (verified_at <= admitted_at AND admitted_at < valid_through)
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  outcome_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id, record_sha256, outcome_sha256)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      effect_id,
      record_sha256,
      outcome_sha256
    )
    ON DELETE RESTRICT
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  state_namespace
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  before_state_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(before_state_raw) BETWEEN 2 AND 262144),
  before_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(after_state_raw) BETWEEN 2 AND 262144),
  after_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (state_namespace, after_state_sha256),
  UNIQUE (intent_id, before_state_sha256, after_state_sha256, record_sha256),
  FOREIGN KEY (intent_id, state_namespace, record_sha256)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      state_namespace,
      record_sha256
    )
    ON DELETE RESTRICT,
  CHECK (
    before_state_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(before_state_raw)
  ),
  CHECK (
    after_state_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(after_state_raw)
  )
);

CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
  outbox_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  record_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL
    CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  before_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  after_state_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id, record_sha256, policy_revision)
    REFERENCES w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      effect_id,
      record_sha256,
      policy_revision
    )
    ON DELETE RESTRICT,
  FOREIGN KEY (intent_id, before_state_sha256, after_state_sha256, record_sha256)
    REFERENCES
      w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
        intent_id,
        before_state_sha256,
        after_state_sha256,
        record_sha256
      )
    ON DELETE RESTRICT,
  CHECK (
    payload_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(payload_raw)
  )
);

CREATE TABLE
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities (
  effect_id
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  intent_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  outbox_id
    w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  payload_raw bytea NOT NULL
    CHECK (pg_catalog.octet_length(payload_raw) BETWEEN 2 AND 262144),
  payload_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  FOREIGN KEY (intent_id, effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents (
      intent_id,
      effect_id
    )
    ON DELETE RESTRICT,
  CHECK (
    payload_sha256 =
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(payload_raw)
  )
);

CREATE TYPE
w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2 AS (
  schema_name text,
  intent_id text,
  durable_intent_sha256 text,
  intent_sha256 text,
  effect_id text,
  principal_id text,
  state_namespace text,
  operation text,
  idempotency_key text,
  mutation_request_sha256 text,
  endpoint_policy_sha256 text,
  policy_revision bigint,
  record_raw bytea,
  record_sha256 text,
  before_state_raw bytea,
  before_state_sha256 text,
  after_state_raw bytea,
  after_state_sha256 text,
  outbox_id text,
  outbox_intent_id text,
  outbox_effect_id text,
  outbox_record_sha256 text,
  outbox_policy_revision bigint,
  outbox_before_state_sha256 text,
  outbox_after_state_sha256 text,
  outbox_payload_raw bytea,
  outbox_payload_sha256 text,
  verified_at text,
  valid_through text,
  admitted_at text,
  outcome_sha256 text
);

CREATE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000',
    MESSAGE = 'authoritative consumption fact is immutable';
END
$function$;

CREATE TRIGGER immutable_consumption_journals
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_consumption_journals
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_effect_consumption_tombstones
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_effect_consumption_tombstones
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_state_transition_associations
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_state_transition_associations
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_consumer_outbox
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_consumer_outbox
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

CREATE TRIGGER immutable_effect_consumer_authorities
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();
CREATE TRIGGER no_truncate_effect_consumer_authorities
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
FROM PUBLIC;

REVOKE ALL ON TYPE
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._deny_fact_change_v2()
FROM PUBLIC;

-- END SOURCE schema56_admission_authority_relations_v1.sql

-- BEGIN SOURCE schema56_admission_owner_entries_v1.sql
-- Schema56 source unit: protected Admission owner-to-owner entry functions.
-- Install after the Intent owner entries and Admission authority relations.
-- LOGIN roles receive neither schema usage nor EXECUTE from this source unit.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  effect_id text,
  intent_id text,
  outbox_id text,
  payload_raw bytea,
  payload_sha256 text
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  c.effect_id::text,
  c.intent_id::text,
  c.outbox_id::text,
  c.payload_raw,
  c.payload_sha256::text
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities AS c
WHERE c.effect_id = requested_effect_id
ORDER BY c.effect_id
FOR UPDATE OF c;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  journal_intent_id text,
  journal_durable_intent_sha256 text,
  journal_locked_intent_sha256 text,
  journal_effect_id text,
  journal_principal_id text,
  journal_state_namespace text,
  journal_operation text,
  journal_idempotency_key text,
  journal_mutation_request_sha256 text,
  journal_endpoint_policy_sha256 text,
  journal_policy_revision bigint,
  journal_record_raw bytea,
  journal_record_sha256 text,
  journal_verified_at timestamp with time zone,
  journal_valid_through timestamp with time zone,
  journal_admitted_at timestamp with time zone,
  journal_outcome_sha256 text,
  tombstone_effect_id text,
  tombstone_intent_id text,
  tombstone_record_sha256 text,
  tombstone_outcome_sha256 text,
  transition_intent_id text,
  transition_state_namespace text,
  transition_before_state_raw bytea,
  transition_before_state_sha256 text,
  transition_after_state_raw bytea,
  transition_after_state_sha256 text,
  transition_record_sha256 text,
  outbox_id text,
  outbox_intent_id text,
  outbox_effect_id text,
  outbox_record_sha256 text,
  outbox_policy_revision bigint,
  outbox_before_state_sha256 text,
  outbox_after_state_sha256 text,
  outbox_payload_raw bytea,
  outbox_payload_sha256 text
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  j.intent_id::text,
  j.durable_intent_sha256::text,
  j.locked_intent_sha256::text,
  j.effect_id::text,
  j.principal_id::text,
  j.state_namespace::text,
  j.operation,
  j.idempotency_key::text,
  j.mutation_request_sha256::text,
  j.endpoint_policy_sha256::text,
  j.policy_revision,
  j.record_raw,
  j.record_sha256::text,
  j.verified_at,
  j.valid_through,
  j.admitted_at,
  j.outcome_sha256::text,
  t.effect_id::text,
  t.intent_id::text,
  t.record_sha256::text,
  t.outcome_sha256::text,
  s.intent_id::text,
  s.state_namespace::text,
  s.before_state_raw,
  s.before_state_sha256::text,
  s.after_state_raw,
  s.after_state_sha256::text,
  s.record_sha256::text,
  o.outbox_id::text,
  o.intent_id::text,
  o.effect_id::text,
  o.record_sha256::text,
  o.policy_revision,
  o.before_state_sha256::text,
  o.after_state_sha256::text,
  o.payload_raw,
  o.payload_sha256::text
FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals AS j
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones AS t
  ON t.effect_id = j.effect_id
 AND t.intent_id = j.intent_id
 AND t.record_sha256 = j.record_sha256
 AND t.outcome_sha256 = j.outcome_sha256
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations AS s
  ON s.intent_id = j.intent_id
 AND s.state_namespace = j.state_namespace
 AND s.record_sha256 = j.record_sha256
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox AS o
  ON o.intent_id = j.intent_id
 AND o.effect_id = j.effect_id
 AND o.record_sha256 = j.record_sha256
 AND o.policy_revision = j.policy_revision
 AND o.before_state_sha256 = s.before_state_sha256
 AND o.after_state_sha256 = s.after_state_sha256
WHERE j.effect_id = requested_effect_id
ORDER BY j.effect_id
FOR SHARE OF j, t, s, o;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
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
  expected_outcome_sha256 text
) RETURNS SETOF
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE journal
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE tombstone
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE transition
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE outbox
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
BEGIN
  SELECT * INTO journal
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
  WHERE intent_id = expected_intent_id
  FOR SHARE;
  SELECT * INTO tombstone
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
  WHERE effect_id = expected_effect_id
  FOR SHARE;
  SELECT * INTO transition
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
  WHERE intent_id = expected_intent_id
  FOR SHARE;
  SELECT * INTO outbox
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
  WHERE intent_id = expected_intent_id
  FOR SHARE;

  IF journal.intent_id IS NULL
     OR tombstone.effect_id IS NULL
     OR transition.intent_id IS NULL
     OR outbox.outbox_id IS NULL
     OR journal.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256
     OR journal.locked_intent_sha256 IS DISTINCT FROM expected_intent_sha256
     OR journal.effect_id IS DISTINCT FROM expected_effect_id
     OR journal.principal_id IS DISTINCT FROM expected_principal_id
     OR journal.state_namespace IS DISTINCT FROM expected_state_namespace
     OR journal.operation IS DISTINCT FROM expected_operation
     OR journal.idempotency_key IS DISTINCT FROM expected_idempotency_key
     OR journal.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256
     OR journal.endpoint_policy_sha256 IS DISTINCT FROM expected_endpoint_policy_sha256
     OR journal.policy_revision IS DISTINCT FROM expected_policy_revision
     OR journal.record_sha256 IS DISTINCT FROM expected_record_sha256
     OR journal.outcome_sha256 IS DISTINCT FROM expected_outcome_sha256
     OR tombstone.intent_id IS DISTINCT FROM journal.intent_id
     OR tombstone.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR tombstone.outcome_sha256 IS DISTINCT FROM journal.outcome_sha256
     OR transition.state_namespace IS DISTINCT FROM journal.state_namespace
     OR transition.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR outbox.effect_id IS DISTINCT FROM journal.effect_id
     OR outbox.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR outbox.policy_revision IS DISTINCT FROM journal.policy_revision
     OR outbox.before_state_sha256 IS DISTINCT FROM transition.before_state_sha256
     OR outbox.after_state_sha256 IS DISTINCT FROM transition.after_state_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'authoritative consumption join mismatch';
  END IF;

  RETURN QUERY SELECT
    'w2cpay.finality-anchor-witness-consumption.v2'::text,
    journal.intent_id::text,
    journal.durable_intent_sha256::text,
    journal.locked_intent_sha256::text,
    journal.effect_id::text,
    journal.principal_id::text,
    journal.state_namespace::text,
    journal.operation,
    journal.idempotency_key::text,
    journal.mutation_request_sha256::text,
    journal.endpoint_policy_sha256::text,
    journal.policy_revision,
    journal.record_raw,
    journal.record_sha256::text,
    transition.before_state_raw,
    transition.before_state_sha256::text,
    transition.after_state_raw,
    transition.after_state_sha256::text,
    outbox.outbox_id::text,
    outbox.intent_id::text,
    outbox.effect_id::text,
    outbox.record_sha256::text,
    outbox.policy_revision,
    outbox.before_state_sha256::text,
    outbox.after_state_sha256::text,
    outbox.payload_raw,
    outbox.payload_sha256::text,
    pg_catalog.to_char(
      journal.verified_at AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    pg_catalog.to_char(
      journal.valid_through AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    pg_catalog.to_char(
      journal.admitted_at AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    journal.outcome_sha256::text;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
  requested_intent_id text,
  requested_durable_intent_sha256 text,
  requested_locked_intent_sha256 text,
  requested_effect_id text,
  requested_principal_id text,
  requested_state_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_mutation_request_sha256 text,
  requested_endpoint_policy_sha256 text,
  requested_policy_revision bigint,
  requested_record_raw bytea,
  requested_record_sha256 text,
  requested_before_state_raw bytea,
  requested_before_state_sha256 text,
  requested_after_state_raw bytea,
  requested_after_state_sha256 text,
  requested_verified_at timestamp with time zone,
  requested_valid_through timestamp with time zone
) RETURNS TABLE (
  admitted_at timestamp with time zone,
  outcome_sha256 text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE authority record;
DECLARE consumer
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities%ROWTYPE;
DECLARE existing_journal
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE existing_tombstone
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE existing_transition
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE existing_outbox
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
DECLARE existing_count bigint;
DECLARE consume_at timestamp with time zone;
DECLARE verified_text text;
DECLARE valid_through_text text;
DECLARE admitted_text text;
DECLARE fields_raw bytea;
DECLARE computed_outcome text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id,
    requested_effect_id,
    requested_principal_id,
    requested_idempotency_key
  );
  PERFORM
    w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
      requested_principal_id,
      requested_effect_id,
      requested_intent_id,
      requested_idempotency_key
    );

  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_intent_pg_v2._admission_authority_source_v2(
    requested_effect_id
  );
  SELECT * INTO STRICT consumer
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  WHERE effect_id = requested_effect_id
  FOR SHARE;

  SELECT
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
     WHERE intent_id = requested_intent_id
        OR effect_id = requested_effect_id
        OR (principal_id = requested_principal_id
            AND idempotency_key = requested_idempotency_key))
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
     WHERE intent_id = requested_intent_id OR effect_id = requested_effect_id)
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
     WHERE intent_id = requested_intent_id
        OR (state_namespace = requested_state_namespace
            AND after_state_sha256 = requested_after_state_sha256))
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
     WHERE intent_id = requested_intent_id
        OR effect_id = requested_effect_id
        OR outbox_id = consumer.outbox_id)
  INTO existing_count;

  IF existing_count > 0 THEN
    SELECT * INTO existing_journal
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;
    SELECT * INTO existing_tombstone
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;
    SELECT * INTO existing_transition
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
    WHERE intent_id = requested_intent_id
    FOR SHARE;
    SELECT * INTO existing_outbox
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;

    IF existing_count IS DISTINCT FROM 4
       OR existing_journal.intent_id IS NULL
       OR existing_tombstone.effect_id IS NULL
       OR existing_transition.intent_id IS NULL
       OR existing_outbox.outbox_id IS NULL
       OR existing_journal.durable_intent_sha256 IS DISTINCT FROM
            requested_durable_intent_sha256
       OR existing_journal.locked_intent_sha256 IS DISTINCT FROM
            requested_locked_intent_sha256
       OR existing_journal.principal_id IS DISTINCT FROM requested_principal_id
       OR existing_journal.state_namespace IS DISTINCT FROM requested_state_namespace
       OR existing_journal.operation IS DISTINCT FROM requested_operation
       OR existing_journal.idempotency_key IS DISTINCT FROM requested_idempotency_key
       OR existing_journal.mutation_request_sha256 IS DISTINCT FROM
            requested_mutation_request_sha256
       OR existing_journal.endpoint_policy_sha256 IS DISTINCT FROM
            requested_endpoint_policy_sha256
       OR existing_journal.policy_revision IS DISTINCT FROM requested_policy_revision
       OR existing_journal.record_raw IS DISTINCT FROM requested_record_raw
       OR existing_journal.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_journal.verified_at IS DISTINCT FROM requested_verified_at
       OR existing_journal.valid_through IS DISTINCT FROM requested_valid_through
       OR existing_tombstone.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_tombstone.outcome_sha256 IS DISTINCT FROM
            existing_journal.outcome_sha256
       OR existing_transition.state_namespace IS DISTINCT FROM
            requested_state_namespace
       OR existing_transition.before_state_raw IS DISTINCT FROM
            requested_before_state_raw
       OR existing_transition.before_state_sha256 IS DISTINCT FROM
            requested_before_state_sha256
       OR existing_transition.after_state_raw IS DISTINCT FROM
            requested_after_state_raw
       OR existing_transition.after_state_sha256 IS DISTINCT FROM
            requested_after_state_sha256
       OR existing_transition.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_outbox.outbox_id IS DISTINCT FROM consumer.outbox_id
       OR existing_outbox.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_outbox.policy_revision IS DISTINCT FROM requested_policy_revision
       OR existing_outbox.before_state_sha256 IS DISTINCT FROM
            requested_before_state_sha256
       OR existing_outbox.after_state_sha256 IS DISTINCT FROM
            requested_after_state_sha256
       OR existing_outbox.payload_raw IS DISTINCT FROM consumer.payload_raw
       OR existing_outbox.payload_sha256 IS DISTINCT FROM consumer.payload_sha256 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2201',
        MESSAGE = 'admission replay conflict';
    END IF;
    RETURN QUERY SELECT
      existing_journal.admitted_at,
      existing_journal.outcome_sha256::text;
    RETURN;
  END IF;

  IF authority.root_active IS NOT TRUE
     OR authority.effect_active IS NOT TRUE
     OR authority.root_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.root_policy_sha256 IS DISTINCT FROM
          requested_endpoint_policy_sha256
     OR authority.effect_principal_id IS DISTINCT FROM requested_principal_id
     OR authority.effect_intent_id IS DISTINCT FROM requested_intent_id
     OR authority.effect_idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR authority.effect_state_namespace IS DISTINCT FROM requested_state_namespace
     OR authority.effect_operation IS DISTINCT FROM requested_operation
     OR authority.effect_mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR authority.effect_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.intent_effect_id IS DISTINCT FROM requested_effect_id
     OR authority.intent_principal_id IS DISTINCT FROM requested_principal_id
     OR authority.intent_state_namespace IS DISTINCT FROM requested_state_namespace
     OR authority.intent_operation IS DISTINCT FROM requested_operation
     OR authority.intent_idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR authority.intent_mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR authority.intent_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.intent_canonical_sha256 IS DISTINCT FROM
          requested_durable_intent_sha256
     OR authority.intent_observed_record_raw IS DISTINCT FROM requested_record_raw
     OR authority.intent_observed_record_sha256 IS DISTINCT FROM requested_record_sha256
     OR consumer.intent_id IS DISTINCT FROM requested_intent_id
     OR consumer.payload_sha256 IS DISTINCT FROM
          w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(consumer.payload_raw)
     OR authority.intent_phase IS DISTINCT FROM 'RESOLVE_ONLY' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'admission authority mismatch';
  END IF;
  IF requested_record_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_record_raw)
     OR requested_before_state_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_before_state_raw)
     OR requested_after_state_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_after_state_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2202',
      MESSAGE = 'admission raw digest mismatch';
  END IF;

  consume_at := pg_catalog.clock_timestamp();
  IF consume_at < requested_verified_at OR consume_at >= requested_valid_through THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'admission validity interval closed';
  END IF;
  verified_text := pg_catalog.to_char(
    requested_verified_at AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  valid_through_text := pg_catalog.to_char(
    requested_valid_through AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  admitted_text := pg_catalog.to_char(
    consume_at AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  fields_raw := pg_catalog.convert_to(
    '{"Schema":' || pg_catalog.to_json(
      'w2cpay.finality-anchor-witness-consumption.v2'::text
    )::text
    || ',"IntentID":' || pg_catalog.to_json(requested_intent_id)::text
    || ',"DurableIntentSHA256":'
    || pg_catalog.to_json(requested_durable_intent_sha256)::text
    || ',"IntentSHA256":'
    || pg_catalog.to_json(requested_locked_intent_sha256)::text
    || ',"EffectID":' || pg_catalog.to_json(requested_effect_id)::text
    || ',"PrincipalID":' || pg_catalog.to_json(requested_principal_id)::text
    || ',"StateNamespace":'
    || pg_catalog.to_json(requested_state_namespace)::text
    || ',"Operation":' || pg_catalog.to_json(requested_operation)::text
    || ',"IdempotencyKey":'
    || pg_catalog.to_json(requested_idempotency_key)::text
    || ',"MutationRequestSHA256":'
    || pg_catalog.to_json(requested_mutation_request_sha256)::text
    || ',"WitnessEndpointPolicySHA256":'
    || pg_catalog.to_json(requested_endpoint_policy_sha256)::text
    || ',"WitnessPolicyRevision":' || requested_policy_revision::text
    || ',"RecordRaw":null,"RecordSHA256":'
    || pg_catalog.to_json(requested_record_sha256)::text
    || ',"BeforeStateRaw":null,"BeforeStateSHA256":'
    || pg_catalog.to_json(requested_before_state_sha256)::text
    || ',"AfterStateRaw":null,"AfterStateSHA256":'
    || pg_catalog.to_json(requested_after_state_sha256)::text
    || ',"OutboxID":' || pg_catalog.to_json(consumer.outbox_id)::text
    || ',"OutboxIntentID":'
    || pg_catalog.to_json(requested_intent_id)::text
    || ',"OutboxEffectID":'
    || pg_catalog.to_json(requested_effect_id)::text
    || ',"OutboxRecordSHA256":'
    || pg_catalog.to_json(requested_record_sha256)::text
    || ',"OutboxPolicyRevision":' || requested_policy_revision::text
    || ',"OutboxBeforeStateSHA256":'
    || pg_catalog.to_json(requested_before_state_sha256)::text
    || ',"OutboxAfterStateSHA256":'
    || pg_catalog.to_json(requested_after_state_sha256)::text
    || ',"OutboxPayloadRaw":null,"OutboxPayloadSHA256":'
    || pg_catalog.to_json(consumer.payload_sha256)::text
    || ',"VerifiedAt":' || pg_catalog.to_json(verified_text)::text
    || ',"ValidThrough":' || pg_catalog.to_json(valid_through_text)::text
    || ',"AdmittedAt":' || pg_catalog.to_json(admitted_text)::text
    || ',"OutcomeSHA256":""}',
    'UTF8'
  );
  computed_outcome :=
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_ADMISSION_V2',
        'UTF8'
      )
      || pg_catalog.int8send(pg_catalog.octet_length(pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2',
        'UTF8'
      )))
      || pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2',
        'UTF8'
      )
      || pg_catalog.int8send(pg_catalog.octet_length(fields_raw))
      || fields_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_record_raw))
      || requested_record_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_before_state_raw))
      || requested_before_state_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_after_state_raw))
      || requested_after_state_raw
      || pg_catalog.int8send(pg_catalog.octet_length(consumer.payload_raw))
      || consumer.payload_raw
    );

  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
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
      requested_intent_id,
      requested_durable_intent_sha256,
      requested_locked_intent_sha256,
      requested_effect_id,
      requested_principal_id,
      requested_state_namespace,
      requested_operation,
      requested_idempotency_key,
      requested_mutation_request_sha256,
      requested_endpoint_policy_sha256,
      requested_policy_revision,
      requested_record_raw,
      requested_record_sha256,
      requested_verified_at,
      requested_valid_through,
      consume_at,
      computed_outcome
    );
  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
      effect_id,
      intent_id,
      record_sha256,
      outcome_sha256
    ) VALUES (
      requested_effect_id,
      requested_intent_id,
      requested_record_sha256,
      computed_outcome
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
      requested_intent_id,
      requested_state_namespace,
      requested_before_state_raw,
      requested_before_state_sha256,
      requested_after_state_raw,
      requested_after_state_sha256,
      requested_record_sha256
    );
  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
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
      consumer.outbox_id,
      requested_intent_id,
      requested_effect_id,
      requested_record_sha256,
      requested_policy_revision,
      requested_before_state_sha256,
      requested_after_state_sha256,
      consumer.payload_raw,
      consumer.payload_sha256
    );

  RETURN QUERY SELECT consume_at, computed_outcome;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(text, text, text, text, text, text, text, text, text, text, bigint, text, text),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(text, text, text, text, text, text, text, text, text, text, bigint, bytea, text, bytea, text, bytea, text, timestamp with time zone, timestamp with time zone)
FROM PUBLIC;

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_workflow_owner;

GRANT USAGE ON TYPE
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
TO w2cpay_fa_workflow_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text)
TO w2cpay_fa_workflow_owner;

-- END SOURCE schema56_admission_owner_entries_v1.sql

-- BEGIN SOURCE schema56_fence_owner_entries_v1.sql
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

-- END SOURCE schema56_fence_owner_entries_v1.sql

-- BEGIN SOURCE schema56_exact_ledger_v2.sql
-- Schema56 source unit: exact-result ledger owner authority.
-- Generated from the reviewed PG16 candidate core. It installs no fixture,
-- runtime binding, credential, or runtime grant.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

DO $exact_ledger_owner$
BEGIN
  IF pg_catalog.to_regrole('w2cpay_fa_exact_pg_v2_owner') IS NULL THEN
    CREATE ROLE w2cpay_fa_exact_pg_v2_owner
      NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
  END IF;
  IF pg_catalog.to_regnamespace('w2cpay_finality_anchor_exact_ledger_pg_v2') IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema56 exact-ledger namespace already exists';
  END IF;
END
$exact_ledger_owner$;

ALTER ROLE w2cpay_fa_exact_pg_v2_owner SET search_path = pg_catalog;
CREATE SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  AUTHORIZATION w2cpay_fa_exact_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
SET LOCAL ROLE w2cpay_fa_exact_pg_v2_owner;
SET LOCAL search_path = w2cpay_finality_anchor_exact_ledger_pg_v2, pg_catalog;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE DOMAIN ledger_identifier AS text
  CHECK (length(VALUE) BETWEEN 3 AND 128 AND VALUE ~ '^[a-z0-9][a-z0-9._:-]+$');
CREATE DOMAIN digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN nonzero_digest64 AS text
  CHECK (VALUE ~ '^[0-9a-f]{64}$' AND VALUE <> repeat('0', 64));

CREATE TABLE runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id ledger_identifier NOT NULL,
  runtime_mode text NOT NULL CHECK (runtime_mode IN ('MUTATOR', 'RESOLVER')),
  active boolean NOT NULL DEFAULT true,
  UNIQUE (principal_id, runtime_mode)
);

CREATE TABLE state_namespaces (
  state_namespace ledger_identifier PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE principal_authorizations (
  principal_id ledger_identifier PRIMARY KEY,
  state_namespace ledger_identifier NOT NULL UNIQUE REFERENCES state_namespaces(state_namespace),
  principal_binding_sha256 nonzero_digest64 NOT NULL UNIQUE,
  authorization_generation bigint NOT NULL CHECK (authorization_generation BETWEEN 1 AND 9223372036854775807),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE trust_policies (
  principal_id ledger_identifier PRIMARY KEY REFERENCES principal_authorizations(principal_id),
  policy_generation bigint NOT NULL CHECK (policy_generation BETWEEN 1 AND 9223372036854775807),
  minimum_anchor_trust_sequence bigint NOT NULL CHECK (minimum_anchor_trust_sequence BETWEEN 1 AND 9223372036854775807),
  minimum_state_sequence bigint NOT NULL CHECK (minimum_state_sequence BETWEEN 1 AND 9223372036854775807),
  trust_raw bytea NOT NULL CHECK (octet_length(trust_raw) BETWEEN 2 AND 262144),
  trust_pin nonzero_digest64 NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (trust_pin = encode(sha256(trust_raw), 'hex'))
);

CREATE TABLE ledger_slots (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  slot_kind text NOT NULL CHECK (slot_kind IN ('RECORD', 'TOMBSTONE')),
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  mutation_request_sha256 nonzero_digest64 NOT NULL,
  canonical_sha256 nonzero_digest64 NOT NULL,
  canonical_raw bytea NOT NULL CHECK (octet_length(canonical_raw) BETWEEN 2 AND 262144),
  before_state_sha256 nonzero_digest64 NOT NULL,
  after_state_sha256 nonzero_digest64 NOT NULL,
  transition_sha256 nonzero_digest64 NOT NULL,
  authorization_generation bigint NOT NULL CHECK (authorization_generation BETWEEN 1 AND 9223372036854775807),
  completed_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key),
  CHECK (canonical_sha256 = encode(sha256(canonical_raw), 'hex'))
);

CREATE TABLE transition_log (
  principal_id ledger_identifier NOT NULL,
  idempotency_key ledger_identifier NOT NULL,
  transition_sha256 nonzero_digest64 NOT NULL,
  transition_raw bytea NOT NULL CHECK (octet_length(transition_raw) BETWEEN 2 AND 262144),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (principal_id, idempotency_key, transition_sha256),
  CHECK (transition_sha256 = encode(sha256(transition_raw), 'hex')),
  FOREIGN KEY (principal_id, idempotency_key)
    REFERENCES ledger_slots(principal_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED
);

ALTER TABLE ledger_slots ADD CONSTRAINT ledger_slot_transition_fk
  FOREIGN KEY (principal_id, idempotency_key, transition_sha256)
  REFERENCES transition_log(principal_id, idempotency_key, transition_sha256)
  DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE state_versions (
  state_namespace ledger_identifier NOT NULL REFERENCES state_namespaces(state_namespace),
  state_sequence bigint NOT NULL CHECK (state_sequence BETWEEN 1 AND 9223372036854775807),
  state_sha256 nonzero_digest64 NOT NULL,
  state_raw bytea NOT NULL CHECK (octet_length(state_raw) BETWEEN 2 AND 262144),
  previous_sequence bigint,
  previous_state_sha256 nonzero_digest64,
  result_principal_id ledger_identifier,
  result_idempotency_key ledger_identifier,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (state_namespace, state_sequence),
  UNIQUE (state_namespace, state_sha256),
  CHECK (state_sha256 = encode(sha256(state_raw), 'hex')),
  CHECK (
    (state_sequence = 1 AND previous_sequence IS NULL AND previous_state_sha256 IS NULL AND
     result_principal_id IS NULL AND result_idempotency_key IS NULL) OR
    (state_sequence > 1 AND previous_sequence = state_sequence - 1 AND previous_state_sha256 IS NOT NULL AND
     result_principal_id IS NOT NULL AND result_idempotency_key IS NOT NULL)
  ),
  FOREIGN KEY (result_principal_id, result_idempotency_key)
    REFERENCES ledger_slots(principal_id, idempotency_key)
    DEFERRABLE INITIALLY DEFERRED
);

CREATE FUNCTION _deny_change_v2() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$fn$;

CREATE TRIGGER immutable_state_namespaces BEFORE UPDATE OR DELETE ON state_namespaces
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_ledger_slots BEFORE UPDATE OR DELETE ON ledger_slots
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_transition_log BEFORE UPDATE OR DELETE ON transition_log
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER immutable_state_versions BEFORE UPDATE OR DELETE ON state_versions
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER no_delete_principal_authorizations BEFORE DELETE ON principal_authorizations
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();
CREATE TRIGGER no_delete_trust_policies BEFORE DELETE ON trust_policies
  FOR EACH ROW EXECUTE FUNCTION _deny_change_v2();

CREATE FUNCTION _sha256_v2(raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
RETURN encode(sha256(raw), 'hex');

CREATE FUNCTION _mutation_request_sha256_v2(operation text, raw bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
SELECT encode(sha256(
  convert_to('W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2', 'UTF8') ||
  decode('00', 'hex') || convert_to(operation, 'UTF8') ||
  decode('00', 'hex') || raw
), 'hex');
$fn$;

CREATE FUNCTION _json_object_v2(raw bytea, label text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $fn$
DECLARE value jsonb;
BEGIN
  IF octet_length(raw) NOT BETWEEN 2 AND 262144 THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' size is invalid';
  END IF;
  BEGIN
    value := convert_from(raw, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' JSON is invalid';
  END;
  IF jsonb_typeof(value) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = label || ' must be an object';
  END IF;
  RETURN value;
END
$fn$;

CREATE FUNCTION _base64url_decode_v2(value text, allow_empty boolean DEFAULT false) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $fn$
DECLARE translated text;
DECLARE remainder integer;
BEGIN
  IF value IS NULL OR value !~ '^[A-Za-z0-9_-]*$' OR (NOT allow_empty AND value = '') THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url';
  END IF;
  remainder := length(value) % 4;
  IF remainder = 1 THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url length';
  END IF;
  translated := translate(value, '-_', '+/');
  IF remainder > 0 THEN
    translated := translated || repeat('=', 4 - remainder);
  END IF;
  BEGIN
    RETURN decode(translated, 'base64');
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid base64url encoding';
  END;
END
$fn$;

CREATE FUNCTION _assert_runtime_v2(expected_principal text, expected_mode text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE binding runtime_bindings%ROWTYPE;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'exact ledger requires READ COMMITTED READ WRITE';
  END IF;
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'exact ledger requires synchronous_commit=on';
  END IF;
  IF expected_mode NOT IN ('MUTATOR', 'RESOLVER') THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'invalid runtime mode';
  END IF;
  SELECT * INTO STRICT binding
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT binding.active OR binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'runtime binding mismatch';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'runtime role is not bound';
END
$fn$;

CREATE FUNCTION _lock_key_v2(principal text, idempotency_key text) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
SELECT pg_advisory_xact_lock(hashtextextended(
  length(principal)::text || ':' || principal || ':' || length(idempotency_key)::text || ':' || idempotency_key,
  878553648257::bigint
));
$fn$;

CREATE FUNCTION begin_key_v2(expected_principal text, idempotency_key text, expected_mode text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'exact ledger requires READ COMMITTED READ WRITE';
  END IF;
  PERFORM set_config('synchronous_commit', 'on', true);
  IF current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'synchronous commit is not on';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  IF idempotency_key !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'invalid idempotency key';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  RETURN true;
END
$fn$;

CREATE FUNCTION load_policy_for_share_v2(expected_principal text, expected_mode text)
RETURNS TABLE (
  principal_id text,
  state_namespace text,
  principal_binding_sha256 text,
  authorization_generation bigint,
  minimum_anchor_trust_sequence bigint,
  minimum_state_sequence bigint,
  trust_raw bytea,
  trust_pin text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE auth principal_authorizations%ROWTYPE;
DECLARE policy trust_policies%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_authorizations.principal_id = expected_principal FOR SHARE;
  IF NOT auth.active THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'principal authorization is inactive';
  END IF;
  SELECT * INTO STRICT policy FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
  WHERE trust_policies.principal_id = expected_principal FOR SHARE;
  IF policy.trust_pin IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(policy.trust_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Trust pin invariant failed';
  END IF;
  RETURN QUERY SELECT auth.principal_id::text, auth.state_namespace::text,
    auth.principal_binding_sha256::text, auth.authorization_generation,
    policy.minimum_anchor_trust_sequence, policy.minimum_state_sequence,
    policy.trust_raw, policy.trust_pin::text;
END
$fn$;

CREATE FUNCTION protected_now_v2(expected_principal text, expected_mode text) RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  RETURN date_trunc('microseconds', clock_timestamp());
END
$fn$;

CREATE FUNCTION lookup_slot_v2(expected_principal text, idempotency_key text, expected_mode text)
RETURNS TABLE(slot_kind text, canonical_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE slot ledger_slots%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO slot FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
  WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = lookup_slot_v2.idempotency_key;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'MISSING'::text, NULL::bytea;
  ELSE
    RETURN QUERY SELECT slot.slot_kind::text, slot.canonical_raw;
  END IF;
END
$fn$;

CREATE FUNCTION reserve_missing_key_v2(expected_principal text, idempotency_key text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  RETURN NOT EXISTS (
    SELECT 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
    WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = reserve_missing_key_v2.idempotency_key
  );
END
$fn$;

CREATE FUNCTION load_state_for_update_v2(expected_principal text, expected_mode text, requested_namespace text)
RETURNS TABLE(state_raw bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE authorized_namespace text;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT principal_authorizations.state_namespace::text INTO STRICT authorized_namespace
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_id = expected_principal AND active FOR SHARE;
  IF authorized_namespace IS DISTINCT FROM requested_namespace THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'state namespace is not authorized';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  RETURN QUERY
    SELECT versions.state_raw
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS versions
    WHERE versions.state_namespace = requested_namespace
    ORDER BY versions.state_sequence DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state version is missing';
  END IF;
END
$fn$;

CREATE FUNCTION assert_state_ancestor_v2(
  expected_principal text,
  expected_mode text,
  requested_namespace text,
  historical_sequence bigint,
  historical_sha256 text,
  current_sha256 text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE answer boolean;
DECLARE authorized_namespace text;
DECLARE latest_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, expected_mode);
  SELECT auth.state_namespace::text INTO authorized_namespace
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations AS auth
  WHERE auth.principal_id = expected_principal AND auth.active
  FOR SHARE;
  IF NOT FOUND OR authorized_namespace IS DISTINCT FROM requested_namespace THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'state namespace is not authorized';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  SELECT state_sha256::text INTO STRICT latest_sha256
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
  WHERE state_namespace = requested_namespace
  ORDER BY state_sequence DESC LIMIT 1;
  IF latest_sha256 IS DISTINCT FROM current_sha256 THEN
    RETURN false;
  END IF;
  WITH RECURSIVE chain AS (
    SELECT v.state_sequence, v.state_sha256::text, v.previous_sequence, v.previous_state_sha256::text
    FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS v
    WHERE v.state_namespace = requested_namespace AND v.state_sha256 = current_sha256
    UNION ALL
    SELECT parent.state_sequence, parent.state_sha256::text, parent.previous_sequence, parent.previous_state_sha256::text
    FROM chain AS child
    JOIN w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions AS parent
      ON parent.state_namespace = requested_namespace
     AND parent.state_sequence = child.previous_sequence
     AND parent.state_sha256 = child.previous_state_sha256
  )
  SELECT EXISTS (
    SELECT 1 FROM chain WHERE state_sequence = historical_sequence AND state_sha256 = historical_sha256
  ) INTO answer;
  RETURN answer;
END
$fn$;

CREATE FUNCTION _publish_core_v2(
  expected_principal text,
  idempotency_key text,
  requested_namespace text,
  expected_operation text,
  expected_request_sha256 text,
  before_sequence bigint,
  before_sha256 text,
  before_raw bytea,
  after_sequence bigint,
  after_sha256 text,
  after_raw bytea,
  record_sha256 text,
  record_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE auth principal_authorizations%ROWTYPE;
DECLARE current_state state_versions%ROWTYPE;
DECLARE before_json jsonb;
DECLARE after_json jsonb;
DECLARE record_json jsonb;
DECLARE request_raw bytea;
DECLARE request_json jsonb;
DECLARE transition_raw bytea;
DECLARE zero_digest constant text := repeat('0', 64);
DECLARE transition_digest text;
DECLARE completed timestamptz;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_id = expected_principal AND active FOR SHARE;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
  WHERE principal_id = expected_principal FOR SHARE;
  IF auth.state_namespace IS DISTINCT FROM requested_namespace OR expected_operation NOT IN ('prepare', 'finalize') OR
     expected_request_sha256 !~ '^[0-9a-f]{64}$' OR expected_request_sha256 = zero_digest THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'publish audience is invalid';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
  WHERE state_namespace = requested_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0005', MESSAGE = 'state namespace is missing';
  END IF;
  SELECT * INTO STRICT current_state
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
  WHERE state_namespace = requested_namespace
  ORDER BY state_sequence DESC LIMIT 1;
  IF current_state.state_sequence IS DISTINCT FROM before_sequence OR
     current_state.state_sha256 IS DISTINCT FROM before_sha256 OR
     current_state.state_raw IS DISTINCT FROM before_raw THEN
    RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'state CAS conflict';
  END IF;
  IF EXISTS (SELECT 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
             WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = _publish_core_v2.idempotency_key) THEN
    RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'idempotency slot conflict';
  END IF;
  IF before_sequence >= 9223372036854775807 OR after_sequence IS DISTINCT FROM before_sequence + 1 OR
     before_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(before_raw) OR
     after_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(after_raw) OR
     record_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(record_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'publish digest or sequence invariant failed';
  END IF;

  before_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(before_raw, 'before state');
  after_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(after_raw, 'after state');
  record_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(record_raw, 'record');
  request_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'mutation_request_base64');
  request_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(request_raw, 'request');
  transition_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'transition_base64');
  transition_digest := record_json ->> 'transition_sha256';

  IF before_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-state.v2' OR
     after_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-state.v2' OR
     before_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     after_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     (before_json ->> 'sequence')::bigint IS DISTINCT FROM before_sequence OR
     (after_json ->> 'sequence')::bigint IS DISTINCT FROM after_sequence OR
     record_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-record.v2' OR
     record_json ->> 'principal_id' IS DISTINCT FROM expected_principal OR
     record_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     record_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     record_json ->> 'operation' IS DISTINCT FROM expected_operation OR
     record_json ->> 'mutation_request_sha256' IS DISTINCT FROM expected_request_sha256 OR
     record_json ->> 'before_state_sha256' IS DISTINCT FROM before_sha256 OR
     record_json ->> 'after_state_sha256' IS DISTINCT FROM after_sha256 OR
     record_json ->> 'authorization_generation' IS NULL OR
     (record_json ->> 'authorization_generation')::bigint IS DISTINCT FROM auth.authorization_generation OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_state_base64') IS DISTINCT FROM before_raw OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'after_state_base64') IS DISTINCT FROM after_raw OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._mutation_request_sha256_v2(expected_operation, request_raw)
       IS DISTINCT FROM expected_request_sha256 OR
     request_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     request_json ->> 'operation' IS DISTINCT FROM expected_operation OR
     request_json ->> 'state_namespace' IS DISTINCT FROM requested_namespace OR
     request_json ->> 'principal_binding_sha256' IS DISTINCT FROM auth.principal_binding_sha256 OR
     (request_json ->> 'expected_state_sequence')::bigint IS DISTINCT FROM before_sequence OR
     request_json ->> 'expected_checkpoint_sha256' IS DISTINCT FROM before_json ->> 'current_checkpoint_sha256' OR
     request_json ->> 'expected_pending_prepare_sha256' IS DISTINCT FROM before_json ->> 'pending_prepare_sha256' OR
     transition_digest !~ '^[0-9a-f]{64}$' OR transition_digest = zero_digest OR
     w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(transition_raw) IS DISTINCT FROM transition_digest THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record/request/state binding failed';
  END IF;

  IF record_json ->> 'mutation_response_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'mutation_response_base64')) OR
     record_json ->> 'signed_receipt_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'signed_receipt_base64')) OR
     record_json ->> 'artifact_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'artifact_base64')) OR
     record_json ->> 'before_checkpoint_sha256' IS DISTINCT FROM
       w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
         w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_checkpoint_base64')) THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record exact-byte digest chain failed';
  END IF;

  IF expected_operation = 'prepare' THEN
    IF before_json ->> 'pending_prepare_sha256' IS DISTINCT FROM zero_digest OR
       before_json ->> 'pending_state_sha256' IS DISTINCT FROM zero_digest OR
       before_json ->> 'pending_transition_operation' IS DISTINCT FROM '' OR
       after_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM before_json ->> 'current_checkpoint_sha256' OR
       after_json ->> 'pending_prepare_sha256' IS DISTINCT FROM record_json ->> 'artifact_sha256' OR
       after_json ->> 'pending_state_sha256' IS NULL OR after_json ->> 'pending_state_sha256' = zero_digest OR
       after_json ->> 'pending_transition_operation' IS DISTINCT FROM record_json ->> 'transition_operation' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM zero_digest OR
       w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_prepare_base64', true) <> ''::bytea THEN
      RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Prepare state transition failed';
    END IF;
  ELSE
    IF before_json ->> 'pending_prepare_sha256' IS NULL OR before_json ->> 'pending_prepare_sha256' = zero_digest OR
       before_json ->> 'pending_state_sha256' IS NULL OR before_json ->> 'pending_state_sha256' = zero_digest OR
       before_json ->> 'pending_transition_operation' IS DISTINCT FROM record_json ->> 'transition_operation' OR
       after_json ->> 'current_checkpoint_sha256' IS DISTINCT FROM record_json ->> 'artifact_sha256' OR
       after_json ->> 'pending_prepare_sha256' IS DISTINCT FROM zero_digest OR
       after_json ->> 'pending_state_sha256' IS DISTINCT FROM zero_digest OR
       after_json ->> 'pending_transition_operation' IS DISTINCT FROM '' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM before_json ->> 'pending_prepare_sha256' OR
       record_json ->> 'before_prepare_sha256' IS DISTINCT FROM
         w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(
           w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(record_json ->> 'before_prepare_base64')) THEN
      RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'Finalize state transition failed';
    END IF;
  END IF;

  BEGIN
    completed := (record_json ->> 'completed_at')::timestamptz;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'record completion time is invalid';
  END;

  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots (
    principal_id, idempotency_key, slot_kind, state_namespace, operation,
    mutation_request_sha256, canonical_sha256, canonical_raw,
    before_state_sha256, after_state_sha256, transition_sha256,
    authorization_generation, completed_at
  ) VALUES (
    expected_principal, idempotency_key, 'RECORD', requested_namespace, expected_operation,
    expected_request_sha256, record_sha256, record_raw,
    before_sha256, after_sha256, transition_digest,
    auth.authorization_generation, completed
  );
  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions (
    state_namespace, state_sequence, state_sha256, state_raw,
    previous_sequence, previous_state_sha256, result_principal_id, result_idempotency_key
  ) VALUES (
    requested_namespace, after_sequence, after_sha256, after_raw,
    before_sequence, before_sha256, expected_principal, idempotency_key
  );
  RETURN true;
END
$fn$;

-- Runtime façade retained for the original exact-ledger MUTATOR. The complete
-- canonical/CAS implementation above remains owner-only so another protected
-- owner can compose it into a larger atomic statement without impersonating a
-- runtime login or duplicating the validation logic.
CREATE FUNCTION publish_v2(
  expected_principal text,
  idempotency_key text,
  requested_namespace text,
  expected_operation text,
  expected_request_sha256 text,
  before_sequence bigint,
  before_sha256 text,
  before_raw bytea,
  after_sequence bigint,
  after_sha256 text,
  after_raw bytea,
  record_sha256 text,
  record_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  RETURN w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
    expected_principal,idempotency_key,requested_namespace,expected_operation,
    expected_request_sha256,before_sequence,before_sha256,before_raw,
    after_sequence,after_sha256,after_raw,record_sha256,record_raw
  );
END
$fn$;

CREATE FUNCTION _publish_transition_core_v2(
  expected_principal text,
  idempotency_key text,
  transition_sha256 text,
  transition_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
DECLARE slot ledger_slots%ROWTYPE;
DECLARE transition_json jsonb;
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_key_v2(expected_principal, idempotency_key);
  SELECT * INTO STRICT slot FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots
  WHERE principal_id = expected_principal AND ledger_slots.idempotency_key = _publish_transition_core_v2.idempotency_key;
  transition_json := w2cpay_finality_anchor_exact_ledger_pg_v2._json_object_v2(transition_raw, 'transition');
  IF slot.slot_kind IS DISTINCT FROM 'RECORD' OR slot.transition_sha256 IS DISTINCT FROM transition_sha256 OR
     transition_sha256 IS DISTINCT FROM w2cpay_finality_anchor_exact_ledger_pg_v2._sha256_v2(transition_raw) OR
     transition_json ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-exact-ledger-transition.v2' OR
     transition_json ->> 'principal_id' IS DISTINCT FROM expected_principal OR
     transition_json ->> 'idempotency_key' IS DISTINCT FROM idempotency_key OR
     transition_json ->> 'state_namespace' IS DISTINCT FROM slot.state_namespace OR
     transition_json ->> 'operation' IS DISTINCT FROM slot.operation OR
     transition_json ->> 'mutation_request_sha256' IS DISTINCT FROM slot.mutation_request_sha256 OR
     transition_json ->> 'before_state_sha256' IS DISTINCT FROM slot.before_state_sha256 OR
     transition_json ->> 'after_state_sha256' IS DISTINCT FROM slot.after_state_sha256 OR
     (transition_json ->> 'authorization_generation')::bigint IS DISTINCT FROM slot.authorization_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P0004', MESSAGE = 'transition binding failed';
  END IF;
  INSERT INTO w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log (
    principal_id, idempotency_key, transition_sha256, transition_raw
  ) VALUES (expected_principal, idempotency_key, transition_sha256, transition_raw);
  RETURN true;
END
$fn$;

CREATE FUNCTION publish_transition_v2(
  expected_principal text,
  idempotency_key text,
  transition_sha256 text,
  transition_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, w2cpay_finality_anchor_exact_ledger_pg_v2
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._assert_runtime_v2(expected_principal, 'MUTATOR');
  RETURN w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
    expected_principal,idempotency_key,transition_sha256,transition_raw
  );
END
$fn$;


REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_exact_ledger_pg_v2 FROM PUBLIC;
RESET ROLE;
-- END SOURCE schema56_exact_ledger_v2.sql

-- BEGIN SOURCE schema56_admission_runtime_v2.sql
-- Schema56 source unit: Admission runtime facade and exact-ledger composition.
-- The reviewed SECURITY DEFINER entries are installed owner-only; Schema57
-- grants their exact runtime surface after the old writer is unusable.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
-- Exact-ledger and Admission owner relations must already be installed.
DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_exact_ledger_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_admission_pg_v2') IS NULL THEN
    RAISE EXCEPTION 'Schema56 exact-ledger and Admission owner sources must be installed first';
  END IF;
END
$precondition$;

SET LOCAL ROLE w2cpay_fa_exact_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(
  expected_principal text, expected_namespace text
) RETURNS TABLE(
  principal_id text,state_namespace text,principal_binding_sha256 text,
  authorization_generation bigint,minimum_anchor_trust_sequence bigint,
  minimum_state_sequence bigint,trust_raw bytea,trust_pin text,state_raw bytea
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE auth w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations%ROWTYPE;
DECLARE policy w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies%ROWTYPE;
DECLARE current_state w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions%ROWTYPE;
BEGIN
  SELECT * INTO STRICT auth FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    WHERE principal_authorizations.principal_id=expected_principal FOR SHARE;
  IF NOT auth.active OR auth.state_namespace IS DISTINCT FROM expected_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission principal authority mismatch';
  END IF;
  SELECT * INTO STRICT policy FROM w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies
    WHERE trust_policies.principal_id=expected_principal FOR SHARE;
  IF policy.trust_pin IS DISTINCT FROM encode(sha256(policy.trust_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='admission Trust pin invariant failed';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces
    WHERE state_namespaces.state_namespace=expected_namespace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission state namespace missing';
  END IF;
  SELECT * INTO STRICT current_state FROM w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions
    WHERE state_versions.state_namespace=expected_namespace
    ORDER BY state_sequence DESC LIMIT 1 FOR UPDATE;
  IF current_state.state_sha256 IS DISTINCT FROM encode(sha256(current_state.state_raw),'hex') THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='admission current State digest invariant failed';
  END IF;
  RETURN QUERY SELECT auth.principal_id::text,auth.state_namespace::text,
    auth.principal_binding_sha256::text,auth.authorization_generation,
    policy.minimum_anchor_trust_sequence,policy.minimum_state_sequence,
    policy.trust_raw,policy.trust_pin::text,current_state.state_raw;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_fa_admission_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(text,text)
  TO w2cpay_fa_admission_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
  text,text,text,text,text,bigint,text,bytea,bigint,text,bytea,text,bytea
) TO w2cpay_fa_admission_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
  text,text,text,bytea
) TO w2cpay_fa_admission_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(text,boolean)
  TO w2cpay_fa_admission_owner;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_admission_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
  expected_principal text,expected_mode text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE binding w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings%ROWTYPE;
DECLARE login pg_catalog.pg_roles%ROWTYPE;
BEGIN
  IF session_user::text IS DISTINCT FROM
       'w2cpay_fa_admission_login' OR
     current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' OR
     expected_mode IS DISTINCT FROM 'ADMISSION' THEN
    RAISE EXCEPTION USING ERRCODE='25001',MESSAGE='admission transaction configuration mismatch';
  END IF;
  SELECT * INTO STRICT binding
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings
    WHERE database_role=session_user::name FOR SHARE;
  SELECT * INTO STRICT login FROM pg_catalog.pg_roles WHERE rolname=session_user;
  IF NOT binding.active OR binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode OR NOT login.rolcanlogin OR
     login.rolinherit OR login.rolsuper OR login.rolcreatedb OR login.rolcreaterole OR
     login.rolreplication OR login.rolbypassrls OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members AS membership
       WHERE membership.member=login.oid OR membership.roleid=login.oid OR membership.grantor=login.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admission runtime binding mismatch';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='admission runtime is not bound';
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(
  expected_principal text,expected_mode text,expected_intent_id text,
  key_principal text,expected_idempotency_key text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM set_config('synchronous_commit','on',true);
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,expected_mode);
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF key_principal IS DISTINCT FROM expected_principal OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission intent key mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    durable.intent_id,durable.effect_id,durable.principal_id,durable.idempotency_key);
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(
  expected_principal text,expected_intent_id text,key_principal text,expected_idempotency_key text
) RETURNS TABLE(
  durable_intent_sha256 text,intent_id text,effect_id text,principal_id text,state_namespace text,
  operation text,idempotency_key text,canonical_intent_raw bytea,canonical_request_raw bytea,
  mutation_request_sha256 text,observed_record_raw bytea,observed_record_sha256 text,
  endpoint_manifest_sha256 text,endpoint_policy_sha256 text,policy_revision bigint,
  principal_binding_sha256 text,authorization_generation bigint,
  minimum_anchor_trust_sequence bigint,minimum_state_sequence bigint,trust_raw bytea,trust_pin text,state_raw bytea
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE authority record;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  IF key_principal IS DISTINCT FROM expected_principal THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission key principal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    expected_principal,(SELECT d.effect_id FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents d
      WHERE d.intent_id=expected_intent_id),expected_intent_id,expected_idempotency_key);
  SELECT * INTO STRICT root FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
    WHERE policy_roots.principal_id=expected_principal;
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE durable_intents.intent_id=expected_intent_id;
  SELECT * INTO STRICT effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_authorizations.effect_id=durable.effect_id;
  SELECT * INTO STRICT manifest FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
    WHERE endpoint_manifests.manifest_sha256=durable.endpoint_manifest_sha256;
  SELECT * INTO STRICT authority FROM w2cpay_finality_anchor_exact_ledger_pg_v2._load_admission_authority_v2(
    expected_principal,durable.state_namespace);
  IF EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals journal
             WHERE journal.intent_id=durable.intent_id) OR
     NOT root.active OR NOT effect.active OR durable.phase IS DISTINCT FROM 'RESOLVE_ONLY' OR
     durable.observed_record_raw IS NULL OR durable.observed_record_sha256 IS NULL OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     effect.intent_id IS DISTINCT FROM durable.intent_id OR effect.principal_id IS DISTINCT FROM durable.principal_id OR
     effect.idempotency_key IS DISTINCT FROM durable.idempotency_key OR
     effect.state_namespace IS DISTINCT FROM durable.state_namespace OR effect.operation IS DISTINCT FROM durable.operation OR
     effect.mutation_request_sha256 IS DISTINCT FROM durable.mutation_request_sha256 OR
     effect.canonical_request_raw IS DISTINCT FROM durable.canonical_request_raw OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     effect.policy_revision IS DISTINCT FROM durable.policy_revision OR
     root.state_namespace IS DISTINCT FROM durable.state_namespace OR
     root.current_policy_revision IS DISTINCT FROM durable.policy_revision OR
     root.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     root.principal_binding_sha256 IS DISTINCT FROM authority.principal_binding_sha256 OR
     root.principal_authorization_generation IS DISTINCT FROM authority.authorization_generation OR
     manifest.witness_policy_sha256 IS DISTINCT FROM root.current_witness_policy_sha256 OR
     manifest.witness_namespace IS DISTINCT FROM durable.state_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='admission protected snapshot mismatch';
  END IF;
  RETURN QUERY SELECT durable.canonical_intent_sha256::text,durable.intent_id::text,durable.effect_id::text,
    durable.principal_id::text,durable.state_namespace::text,durable.operation,durable.idempotency_key::text,
    durable.canonical_intent_raw,durable.canonical_request_raw,durable.mutation_request_sha256::text,
    durable.observed_record_raw,durable.observed_record_sha256::text,durable.endpoint_manifest_sha256::text,
    manifest.witness_policy_sha256::text,durable.policy_revision,authority.principal_binding_sha256::text,
    authority.authorization_generation,authority.minimum_anchor_trust_sequence,authority.minimum_state_sequence,
    authority.trust_raw,authority.trust_pin::text,authority.state_raw;
END
$fn$;

REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
  requested_intent_id text, requested_durable_intent_sha256 text,
  requested_locked_intent_sha256 text, requested_effect_id text,
  requested_principal_id text, requested_state_namespace text,
  requested_operation text, requested_idempotency_key text,
  requested_mutation_request_sha256 text, requested_endpoint_policy_sha256 text,
  requested_policy_revision bigint, requested_record_raw bytea,
  requested_record_sha256 text, requested_before_state_raw bytea,
  requested_before_state_sha256 text, requested_after_state_raw bytea,
  requested_after_state_sha256 text,
  requested_verified_at timestamptz, requested_valid_through timestamptz
) RETURNS TABLE(admitted_at timestamptz, outcome_sha256 text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE before_sequence bigint;
DECLARE after_sequence bigint;
DECLARE record_json jsonb;
DECLARE transition_raw bytea;
DECLARE transition_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    requested_principal_id,'ADMISSION');
  before_sequence := (convert_from(requested_before_state_raw,'UTF8')::jsonb ->> 'sequence')::bigint;
  after_sequence := (convert_from(requested_after_state_raw,'UTF8')::jsonb ->> 'sequence')::bigint;
  IF NOT w2cpay_finality_anchor_exact_ledger_pg_v2._publish_core_v2(
    requested_principal_id,requested_idempotency_key,requested_state_namespace,
    requested_operation,requested_mutation_request_sha256,
    before_sequence,requested_before_state_sha256,requested_before_state_raw,
    after_sequence,requested_after_state_sha256,requested_after_state_raw,
    requested_record_sha256,requested_record_raw
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='exact ledger publish core returned false';
  END IF;
  record_json := convert_from(requested_record_raw,'UTF8')::jsonb;
  transition_raw := w2cpay_finality_anchor_exact_ledger_pg_v2._base64url_decode_v2(
    record_json ->> 'transition_base64');
  transition_sha256 := record_json ->> 'transition_sha256';
  IF NOT w2cpay_finality_anchor_exact_ledger_pg_v2._publish_transition_core_v2(
    requested_principal_id,requested_idempotency_key,transition_sha256,transition_raw
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='exact ledger transition core returned false';
  END IF;
  RETURN QUERY SELECT result.admitted_at,result.outcome_sha256
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    requested_intent_id,requested_durable_intent_sha256,requested_locked_intent_sha256,
    requested_effect_id,requested_principal_id,requested_state_namespace,requested_operation,
    requested_idempotency_key,requested_mutation_request_sha256,requested_endpoint_policy_sha256,
    requested_policy_revision,requested_record_raw,requested_record_sha256,
    requested_before_state_raw,requested_before_state_sha256,requested_after_state_raw,
    requested_after_state_sha256,requested_verified_at,requested_valid_through
  ) AS result;
END
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(
  text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamptz,timestamptz
) FROM PUBLIC;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  FROM w2cpay_fa_admission_login;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2
  FROM w2cpay_fa_admission_login;
-- Schema56 keeps the Admission runtime entries owner-only.

RESET ROLE;

-- Fresh-primary read/lock resolver used after any ambiguous Admission result.
-- It is rollback-only in the Go adapter: the locks protect one exact snapshot,
-- while no resolver SQL mutates the durable facts.
SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(
  expected_principal text,expected_mode text,expected_intent_id text,
  key_principal text,expected_idempotency_key text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
BEGIN
  PERFORM set_config('synchronous_commit','on',true);
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(
    expected_principal,expected_mode);
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF key_principal IS DISTINCT FROM expected_principal OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution key mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    durable.intent_id,durable.effect_id,durable.principal_id,durable.idempotency_key);
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(
  expected_principal text,expected_intent_id text,key_principal text,expected_idempotency_key text
) RETURNS TABLE(
  durable_intent_sha256 text,intent_id text,effect_id text,principal_id text,state_namespace text,
  operation text,idempotency_key text,canonical_intent_raw bytea,canonical_request_raw bytea,
  mutation_request_sha256 text,observed_record_raw bytea,observed_record_sha256 text,
  phase text,endpoint_policy_sha256 text,policy_revision bigint
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  IF key_principal IS DISTINCT FROM expected_principal THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution principal mismatch';
  END IF;
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE durable_intents.intent_id=expected_intent_id;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
    expected_principal,durable.effect_id,expected_intent_id,expected_idempotency_key);
  SELECT * INTO STRICT effect FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
    WHERE effect_authorizations.effect_id=durable.effect_id;
  SELECT * INTO STRICT manifest FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
    WHERE endpoint_manifests.manifest_sha256=durable.endpoint_manifest_sha256;
  IF durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     durable.phase NOT IN ('RESOLVE_ONLY','CONSUMED') OR
     durable.observed_record_raw IS NULL OR durable.observed_record_sha256 IS NULL OR
     effect.intent_id IS DISTINCT FROM durable.intent_id OR
     effect.principal_id IS DISTINCT FROM durable.principal_id OR
     effect.state_namespace IS DISTINCT FROM durable.state_namespace OR
     effect.operation IS DISTINCT FROM durable.operation OR
     effect.idempotency_key IS DISTINCT FROM durable.idempotency_key OR
     effect.mutation_request_sha256 IS DISTINCT FROM durable.mutation_request_sha256 OR
     effect.canonical_request_raw IS DISTINCT FROM durable.canonical_request_raw OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM durable.endpoint_manifest_sha256 OR
     effect.policy_revision IS DISTINCT FROM durable.policy_revision OR
     manifest.witness_namespace IS DISTINCT FROM durable.state_namespace THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution intent mismatch';
  END IF;
  RETURN QUERY SELECT durable.canonical_intent_sha256::text,durable.intent_id::text,
    durable.effect_id::text,durable.principal_id::text,durable.state_namespace::text,
    durable.operation,durable.idempotency_key::text,durable.canonical_intent_raw,
    durable.canonical_request_raw,durable.mutation_request_sha256::text,
    durable.observed_record_raw,durable.observed_record_sha256::text,durable.phase,
    manifest.witness_policy_sha256::text,durable.policy_revision;
END
$fn$;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
  expected_principal text,expected_intent_id text,expected_durable_intent_sha256 text,
  expected_locked_intent_sha256 text,expected_effect_id text,expected_state_namespace text,
  expected_operation text,expected_idempotency_key text,expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,expected_policy_revision bigint,expected_record_sha256 text
) RETURNS SETOF w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE durable w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE journal_count integer;
DECLARE tombstone_count integer;
DECLARE transition_count integer;
DECLARE outbox_count integer;
DECLARE expected_outcome_sha256 text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(expected_principal,'ADMISSION');
  SELECT * INTO STRICT durable FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
    WHERE intent_id=expected_intent_id;
  IF durable.effect_id IS DISTINCT FROM expected_effect_id OR
     durable.principal_id IS DISTINCT FROM expected_principal OR
     durable.state_namespace IS DISTINCT FROM expected_state_namespace OR
     durable.operation IS DISTINCT FROM expected_operation OR
     durable.idempotency_key IS DISTINCT FROM expected_idempotency_key OR
     durable.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256 OR
     durable.policy_revision IS DISTINCT FROM expected_policy_revision OR
     durable.observed_record_sha256 IS DISTINCT FROM expected_record_sha256 THEN
    RAISE EXCEPTION USING ERRCODE='P2201',MESSAGE='consumption resolution comparator mismatch';
  END IF;
  SELECT count(*) INTO journal_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id=expected_intent_id;
  SELECT count(*) INTO tombstone_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
    WHERE effect_id=expected_effect_id;
  SELECT count(*) INTO transition_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
    WHERE intent_id=expected_intent_id;
  SELECT count(*) INTO outbox_count FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    WHERE intent_id=expected_intent_id;
  IF journal_count=0 AND tombstone_count=0 AND transition_count=0 AND outbox_count=0 THEN
    RETURN;
  END IF;
  IF journal_count<>1 OR tombstone_count<>1 OR transition_count<>1 OR outbox_count<>1 THEN
    RAISE EXCEPTION USING ERRCODE='P2202',MESSAGE='consumed intent has incomplete facts';
  END IF;
  SELECT outcome_sha256::text INTO STRICT expected_outcome_sha256
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id=expected_intent_id;
  RETURN QUERY SELECT * FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    expected_intent_id,expected_durable_intent_sha256,expected_locked_intent_sha256,
    expected_effect_id,expected_principal,expected_state_namespace,expected_operation,
    expected_idempotency_key,expected_mutation_request_sha256,expected_endpoint_policy_sha256,
    expected_policy_revision,expected_record_sha256,expected_outcome_sha256);
END
$fn$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text),
  w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(
    text,text,text,text,text,text,text,text,text,text,bigint,text
  ) FROM PUBLIC;
-- Schema56 keeps the Admission resolver entries owner-only.

RESET ROLE;

-- END SOURCE schema56_admission_runtime_v2.sql

-- BEGIN SOURCE schema56_fence_consumption_runtime_v2.sql
-- Schema56 source unit: fence-consumption runtime facade.
-- Install after the Intent, Admission and Fence owner entry sources. The login
-- receives only these three SECURITY DEFINER entry points and no relation ACL.

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;

SET LOCAL ROLE w2cpay_fa_fence_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
  expected_principal text,
  expected_mode text
) RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE binding
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings%ROWTYPE;
DECLARE login_role pg_catalog.pg_roles%ROWTYPE;
BEGIN
  IF session_user::text IS DISTINCT FROM 'w2cpay_fa_fence_consumption_login'
     OR expected_mode IS DISTINCT FROM 'FENCE_CONSUMPTION'
     OR pg_catalog.current_setting('transaction_isolation') IS DISTINCT FROM
          'read committed'
     OR pg_catalog.current_setting('transaction_read_only') IS DISTINCT FROM 'off'
     OR pg_catalog.current_setting('synchronous_commit') IS DISTINCT FROM 'on'
     OR pg_catalog.current_setting('lock_timeout')::interval = interval '0'
     OR pg_catalog.current_setting('lock_timeout')::interval > interval '3 seconds'
     OR pg_catalog.current_setting('statement_timeout')::interval = interval '0'
     OR pg_catalog.current_setting('statement_timeout')::interval > interval '4 seconds'
     OR pg_catalog.current_setting(
          'idle_in_transaction_session_timeout'
        )::interval <= interval '60 seconds' THEN
    RAISE EXCEPTION USING ERRCODE = '25001',
      MESSAGE = 'invalid fence consumption transaction';
  END IF;

  SELECT * INTO STRICT login_role
  FROM pg_catalog.pg_roles
  WHERE rolname = session_user;
  IF NOT login_role.rolcanlogin
     OR login_role.rolinherit
     OR login_role.rolsuper
     OR login_role.rolcreatedb
     OR login_role.rolcreaterole
     OR login_role.rolreplication
     OR login_role.rolbypassrls
     OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_auth_members AS membership
       WHERE membership.member = login_role.oid
          OR membership.roleid = login_role.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime role drifted';
  END IF;

  SELECT * INTO binding
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT FOUND
     OR NOT binding.active
     OR binding.principal_id IS DISTINCT FROM expected_principal
     OR binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime binding mismatch';
  END IF;
EXCEPTION
  WHEN NO_DATA_FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'fence consumption runtime is not bound';
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
  claimed_principal text,
  claimed_mode text,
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
  expected_outcome_sha256 text
) RETURNS SETOF
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  PERFORM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
      claimed_principal,
      claimed_mode
    );
  IF claimed_principal IS DISTINCT FROM expected_principal_id THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'consumption principal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    expected_intent_id,
    expected_effect_id,
    expected_principal_id,
    expected_idempotency_key
  );
  PERFORM
    w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
      expected_intent_id,
      expected_effect_id,
      expected_principal_id,
      expected_idempotency_key
    );
  RETURN QUERY
  SELECT *
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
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
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
  claimed_principal text,
  claimed_mode text,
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
  expected_outcome_sha256 text
) RETURNS TABLE(phase text, armed_fence_raw bytea, consumed_fence_raw bytea)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE fence
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  PERFORM *
  FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
      .load_exact_stored_consumption_v2(
        claimed_principal,
        claimed_mode,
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
  WHERE intent_id = expected_intent_id
    AND effect_id = expected_effect_id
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
  RETURN QUERY
  SELECT fence.phase, fence.armed_fence_raw, fence.consumed_fence_raw;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
  claimed_principal text,
  claimed_mode text,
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
BEGIN
  PERFORM *
  FROM
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
      .load_exact_stored_consumption_v2(
        claimed_principal,
        claimed_mode,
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
  RETURN
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._consume_armed_fence_v2(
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
      expected_outcome_sha256,
      requested_consumed_fence_raw,
      requested_consumed_fence_sha256
    );
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
    text, text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_exact_paid_workflow_login,
  w2cpay_fa_fence_consumption_login;

REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
FROM w2cpay_fa_fence_consumption_login;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
FROM w2cpay_fa_fence_consumption_login;
-- Schema56 keeps the Fence consumption entries owner-only.

RESET ROLE;

-- END SOURCE schema56_fence_consumption_runtime_v2.sql

-- BEGIN SOURCE schema56_workflow_authority_relations_v1.sql
-- Schema56 source unit: owner-only workflow authority relations.
-- It must be installed after schema56_intent_core_types_v1.sql in the same
-- migration transaction. No LOGIN role receives schema or relation access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings (
  database_role name PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'WORKFLOW_AUTHORITY'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections (
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  aggregate_version bigint NOT NULL CHECK (aggregate_version BETWEEN 1 AND 9223372036854775807),
  aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  PRIMARY KEY (business_root_id, aggregate_id)
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts (
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  business_root_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  durable_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  payload_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  stored_consumption_outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  consumed_fence_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  target_aggregate_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  previous_aggregate_version bigint NOT NULL CHECK (previous_aggregate_version >= 1),
  previous_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_aggregate_version bigint NOT NULL,
  applied_aggregate_state_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  applied_at timestamp with time zone NOT NULL,
  receipt_raw bytea NOT NULL CHECK (pg_catalog.octet_length(receipt_raw) BETWEEN 2 AND 32768),
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  UNIQUE (business_root_id, target_aggregate_id, applied_aggregate_version),
  UNIQUE (effect_id, receipt_sha256),
  CHECK (applied_aggregate_version = previous_aggregate_version + 1),
  CHECK (applied_at >= '0001-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (applied_at < '10000-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (
    receipt_sha256 = pg_catalog.encode(public.digest(receipt_raw, 'sha256'), 'hex')
  )
);

CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks (
  outbox_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  receipt_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  acknowledged_at timestamp with time zone NOT NULL,
  FOREIGN KEY (effect_id, receipt_sha256)
    REFERENCES w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts (
      effect_id,
      receipt_sha256
    )
    ON DELETE RESTRICT,
  CHECK (acknowledged_at >= '0001-01-01 00:00:00+00'::timestamp with time zone),
  CHECK (acknowledged_at < '10000-01-01 00:00:00+00'::timestamp with time zone)
);

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2302',
    MESSAGE = 'workflow authority permanent fact is immutable';
END
$function$;

CREATE TRIGGER immutable_workflow_effect_receipts
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER no_truncate_workflow_effect_receipts
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER immutable_consumer_outbox_acks
BEFORE UPDATE OR DELETE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FOR EACH ROW
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

CREATE TRIGGER no_truncate_consumer_outbox_acks
BEFORE TRUNCATE
ON w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FOR EACH STATEMENT
EXECUTE FUNCTION w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1();

REVOKE ALL ON TABLE
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks
FROM PUBLIC;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_permanent_fact_change_v1()
FROM PUBLIC;

-- END SOURCE schema56_workflow_authority_relations_v1.sql

-- BEGIN SOURCE schema56_workflow_owner_entries_v1.sql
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

-- END SOURCE schema56_workflow_owner_entries_v1.sql

RESET ROLE;
SET LOCAL search_path = pg_catalog;
DO $schema56_postcondition$
DECLARE runtime_role name;
DECLARE object_row record;
DECLARE privilege_name text;
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
      AND (
        role_row.rolcanlogin OR role_row.rolinherit OR role_row.rolsuper
        OR role_row.rolcreatedb OR role_row.rolcreaterole
        OR role_row.rolreplication OR role_row.rolbypassrls
      )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS member_role
      ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles AS granted_role
      ON granted_role.oid = membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 runtime identity is active or has membership';
  END IF;

  IF (SELECT pg_catalog.count(*)
      FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_exact_ledger_pg_v2.runtime_bindings) <> 0 THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 installed a runtime binding';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_admission_login'::name,
    'w2cpay_fa_fence_consumption_login'::name,
    'w2cpay_fa_exact_paid_workflow_login'::name
  ] LOOP
    FOR object_row IN
      SELECT procedure_row.oid
      FROM pg_catalog.pg_proc AS procedure_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid = procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(
           runtime_role, object_row.oid, 'EXECUTE'
         ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
          MESSAGE = 'Schema56 installed runtime EXECUTE';
      END IF;
    END LOOP;
    FOR object_row IN
      SELECT relation_row.oid
      FROM pg_catalog.pg_class AS relation_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid = relation_row.relnamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
        AND relation_row.relkind IN ('r','p','v','m','S','f')
    LOOP
      FOREACH privilege_name IN ARRAY ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ] LOOP
        IF pg_catalog.has_table_privilege(
             runtime_role, object_row.oid, privilege_name
           ) THEN
          RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'Schema56 installed a runtime relation privilege';
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;
END
$schema56_postcondition$;

COMMIT;