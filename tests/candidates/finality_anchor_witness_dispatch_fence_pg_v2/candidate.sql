\set ON_ERROR_STOP on

-- ISOLATED, NON-PRODUCTION ADD-ON CANDIDATE ONLY.
-- Load witness-intent-pg-v2 and witness-dispatch-pg-v2 candidates first.
-- This is not a migration and grants no Workflow/payment authority.

DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_witness_intent_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_dispatch_pg_v2') IS NULL THEN
    RAISE EXCEPTION 'intent and dispatch PG v2 candidates must be loaded first';
  END IF;
END
$precondition$;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a') THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a
      LOGIN PASSWORD 'candidate-fenced-dispatcher-a-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b') THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b
      LOGIN PASSWORD 'candidate-fenced-dispatcher-b-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a') THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a
      LOGIN PASSWORD 'candidate-fence-consumer-a-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b') THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b
      LOGIN PASSWORD 'candidate-fence-consumer-b-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $membership$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_witness_dispatch_fence_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_witness_dispatch_fence_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
      'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
    )
  ) THEN
    RAISE EXCEPTION 'fence roles must have no role membership';
  END IF;
END
$membership$;

DO $database_acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format(
    'REVOKE TEMPORARY ON DATABASE %I FROM %I, %I, %I, %I', current_database(),
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
    'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
  );
END
$database_acl$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  AUTHORIZATION w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 TO
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;

-- The new runtime identities replace the old raw-dispatch bindings. Old
-- logins retain neither a binding nor EXECUTE on the raw endpoint entry.
SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
DELETE FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings
WHERE principal_id IN ('principal.candidate', 'principal.other');
INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings(
  database_role, principal_id, runtime_mode, active
) VALUES
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a', 'principal.candidate', 'DISPATCHER', true),
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b', 'principal.other', 'DISPATCHER', true);
REVOKE EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(
    text,text,text,text,text,text,text,text,text,text,text,bigint
  ) FROM PUBLIC,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(
    text,text,text,text,text,text,text,text,text,text,text,bigint
  ) TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT REFERENCES ON
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT REFERENCES ON
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  TO w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
SET search_path = pg_catalog;

ALTER DEFAULT PRIVILEGES
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  runtime_mode text NOT NULL CHECK (runtime_mode IN ('FENCED_DISPATCHER','FENCE_CONSUMPTION')),
  active boolean NOT NULL DEFAULT true,
  UNIQUE(principal_id,runtime_mode)
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences (
  armed_fence_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 PRIMARY KEY,
  armed_fence_raw bytea NOT NULL CHECK (octet_length(armed_fence_raw) BETWEEN 2 AND 16384),
  fence_spec_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  fence_spec_raw bytea NOT NULL CHECK (octet_length(fence_spec_raw) BETWEEN 2 AND 16384),
  phase text NOT NULL CHECK (phase IN ('ARMED', 'CONSUMED')),
  durable_intent_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  intent_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  effect_id w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL UNIQUE,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  witness_namespace w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  operation text NOT NULL CHECK (operation IN ('prepare', 'finalize')),
  idempotency_key w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
  mutation_request_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  endpoint_manifest_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  policy_revision bigint NOT NULL CHECK (policy_revision BETWEEN 1 AND 9223372036854775807),
  current_witness_policy_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  principal_binding_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  server_ca_generation bigint NOT NULL CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  mapping_generation bigint NOT NULL CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  consumed_fence_raw bytea,
  consumed_fence_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  consumed_record_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  stored_consumption_outcome_sha256 w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2,
  armed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  consumed_at timestamptz,
  UNIQUE (principal_id, idempotency_key),
  FOREIGN KEY (intent_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id),
  FOREIGN KEY (effect_id)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(effect_id),
  FOREIGN KEY (principal_id, idempotency_key)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(principal_id, idempotency_key),
  FOREIGN KEY (endpoint_manifest_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(manifest_sha256),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials(
      server_ca_generation, server_ca_bundle_sha256
    ),
  FOREIGN KEY (principal_id, mapping_generation, client_certificate_spki_sha256)
    REFERENCES w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(
      principal_id, mapping_generation, client_certificate_spki_sha256
    ),
  CHECK (armed_fence_sha256 = encode(sha256(armed_fence_raw), 'hex')),
  CHECK (fence_spec_sha256 = encode(sha256(fence_spec_raw), 'hex')),
  CHECK (
    (phase = 'ARMED' AND consumed_fence_raw IS NULL AND consumed_fence_sha256 IS NULL AND
      consumed_record_sha256 IS NULL AND stored_consumption_outcome_sha256 IS NULL AND
      consumed_at IS NULL) OR
    (phase = 'CONSUMED' AND consumed_fence_raw IS NOT NULL AND consumed_fence_sha256 IS NOT NULL AND
      consumed_record_sha256 IS NOT NULL AND stored_consumption_outcome_sha256 IS NOT NULL AND
      consumed_at IS NOT NULL AND consumed_fence_sha256 = encode(sha256(consumed_fence_raw), 'hex'))
  )
);

CREATE INDEX armed_fences_by_principal_v2
  ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(principal_id)
  WHERE phase = 'ARMED';
CREATE INDEX armed_fences_by_ca_v2
  ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(
    server_ca_generation, server_ca_bundle_sha256
  ) WHERE phase = 'ARMED';

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._deny_fence_change_v2()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'dispatch fence is immutable';
END
$fn$;
CREATE TRIGGER immutable_dispatch_fences
  BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._deny_fence_change_v2();

-- Re-derive every protected scalar from both sealed raw documents whenever an
-- existing row is selected. This is deliberately independent of the immutable
-- trigger: restore, physical corruption, or an owner-bypass must still fail
-- closed before an existing fence can mint a process-local wire permit.
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(
  fence w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE spec_document jsonb;
DECLARE armed_document jsonb;
BEGIN
  IF fence.armed_fence_sha256 IS NULL OR
     fence.phase IS DISTINCT FROM 'ARMED' OR
     fence.consumed_fence_raw IS NOT NULL OR
     fence.consumed_fence_sha256 IS NOT NULL OR
     fence.consumed_record_sha256 IS NOT NULL OR
     fence.stored_consumption_outcome_sha256 IS NOT NULL OR
     fence.consumed_at IS NOT NULL OR
     octet_length(fence.fence_spec_raw) NOT BETWEEN 2 AND 16384 OR
     octet_length(fence.armed_fence_raw) NOT BETWEEN 2 AND 16384 OR
     fence.fence_spec_sha256 IS DISTINCT FROM encode(sha256(fence.fence_spec_raw), 'hex') OR
     fence.armed_fence_sha256 IS DISTINCT FROM encode(sha256(fence.armed_fence_raw), 'hex') THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'invalid persisted ARMED fence';
  END IF;
  spec_document := convert_from(fence.fence_spec_raw, 'UTF8')::jsonb;
  armed_document := convert_from(fence.armed_fence_raw, 'UTF8')::jsonb;
  IF spec_document IS DISTINCT FROM jsonb_build_object(
       'schema', 'w2cpay.finality-anchor-witness-dispatch-fence-spec.v2',
       'durable_intent_sha256', fence.durable_intent_sha256,
       'intent_id', fence.intent_id, 'effect_id', fence.effect_id,
       'principal_id', fence.principal_id, 'witness_namespace', fence.witness_namespace,
       'operation', fence.operation, 'idempotency_key', fence.idempotency_key,
       'mutation_request_sha256', fence.mutation_request_sha256,
       'witness_endpoint_manifest_sha256', fence.endpoint_manifest_sha256,
       'witness_policy_revision', fence.policy_revision
     ) OR armed_document IS DISTINCT FROM jsonb_build_object(
       'schema', 'w2cpay.finality-anchor-witness-dispatch-fence-identity.v2',
       'durable_intent_sha256', fence.durable_intent_sha256,
       'intent_id', fence.intent_id, 'effect_id', fence.effect_id,
       'principal_id', fence.principal_id, 'witness_namespace', fence.witness_namespace,
       'operation', fence.operation, 'idempotency_key', fence.idempotency_key,
       'mutation_request_sha256', fence.mutation_request_sha256,
       'witness_endpoint_manifest_sha256', fence.endpoint_manifest_sha256,
       'witness_policy_revision', fence.policy_revision,
       'current_witness_policy_sha256', fence.current_witness_policy_sha256
     ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2102', MESSAGE = 'persisted ARMED fence seal mismatch';
  END IF;
  RETURN true;
END
$fn$;

CREATE TYPE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.endpoint_snapshot_v2 AS (
  durable_intent_sha256 text, intent_id text, effect_id text, principal_id text,
  witness_namespace text, operation text, idempotency_key text,
  mutation_request_sha256 text, endpoint_manifest_sha256 text, policy_revision bigint,
  canonical_intent_raw bytea, canonical_request_raw bytea,
  current_witness_policy_sha256 text, current_principal_binding_sha256 text,
  https_authority text, server_name text, alpn text, server_spki_sha256 text,
  server_ca_bundle_sha256 text, server_ca_generation bigint, client_principal_id text,
  client_certificate_spki_sha256 text, client_spki_mapping_generation bigint,
  manifest_witness_namespace text, manifest_witness_policy_sha256 text,
  prepare_path text, finalize_path text, resolve_path text, manifest_raw bytea,
  manifest_sha256 text, canonical_server_ca_bundle_raw bytea, credential_locator text,
  mapping_principal_id text, mapping_generation bigint, mapping_client_spki_sha256 text,
  client_certificate_chain_der bytea[]
);

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
  expected_principal text,
  expected_mode text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE binding
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings%ROWTYPE;
DECLARE login_role pg_catalog.pg_roles%ROWTYPE;
DECLARE owner_role pg_catalog.pg_roles%ROWTYPE;
DECLARE candidate record;
DECLARE allowed_functions oid[];
DECLARE allowed_owner_functions oid[];
DECLARE allowed_runtime_schemas oid[];
DECLARE allowed_owner_schemas oid[];
DECLARE admission_schema oid;
DECLARE restore_schema oid;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' OR
     current_setting('lock_timeout')::interval = interval '0' OR
     current_setting('lock_timeout')::interval > interval '3 seconds' OR
     current_setting('statement_timeout')::interval = interval '0' OR
     current_setting('statement_timeout')::interval > interval '4 seconds' OR
     current_setting('idle_in_transaction_session_timeout')::interval <= interval '60 seconds' OR
     expected_mode NOT IN ('FENCED_DISPATCHER','FENCE_CONSUMPTION') THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'invalid fenced dispatch transaction';
  END IF;
  SELECT * INTO STRICT login_role FROM pg_catalog.pg_roles WHERE rolname = session_user;
  SELECT * INTO STRICT owner_role FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_fa_witness_dispatch_fence_pg_v2_owner';
  IF ((expected_mode = 'FENCED_DISPATCHER' AND login_role.rolname NOT IN (
        'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a',
        'w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b'
      )) OR (expected_mode = 'FENCE_CONSUMPTION' AND login_role.rolname NOT IN (
        'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a',
        'w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b'
      ))) OR NOT login_role.rolcanlogin OR login_role.rolsuper OR
     login_role.rolcreatedb OR login_role.rolcreaterole OR login_role.rolreplication OR
     login_role.rolbypassrls OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       WHERE membership.member = login_role.oid OR membership.roleid = login_role.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fenced runtime role drifted';
  END IF;
  IF owner_role.rolcanlogin OR owner_role.rolsuper OR owner_role.rolcreatedb OR
     owner_role.rolcreaterole OR owner_role.rolreplication OR owner_role.rolbypassrls OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       WHERE membership.member = owner_role.oid OR membership.roleid = owner_role.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence owner role drifted';
  END IF;

  IF pg_catalog.has_database_privilege(session_user, current_database(), 'TEMPORARY') OR
     pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE') OR
     pg_catalog.has_database_privilege(owner_role.rolname, current_database(), 'TEMPORARY') OR
     pg_catalog.has_database_privilege(owner_role.rolname, current_database(), 'CREATE') THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence database ACL drifted';
  END IF;

  admission_schema := pg_catalog.to_regnamespace(
    'w2cpay_finality_anchor_witness_admission_pg_v2'
  );
  restore_schema := pg_catalog.to_regnamespace(
    'w2cpay_finality_anchor_witness_restore_v2'
  );
  allowed_runtime_schemas := ARRAY[
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'::regnamespace::oid
  ];
  allowed_owner_schemas := ARRAY[
    'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'::regnamespace::oid,
    'w2cpay_finality_anchor_witness_dispatch_pg_v2'::regnamespace::oid,
    'w2cpay_finality_anchor_witness_intent_pg_v2'::regnamespace::oid
  ];
  IF admission_schema IS NOT NULL THEN
    allowed_owner_schemas := allowed_owner_schemas || admission_schema;
  END IF;
  IF restore_schema IS NOT NULL THEN
    allowed_owner_schemas := allowed_owner_schemas || restore_schema;
  END IF;
  FOR candidate IN
    SELECT namespace.oid, namespace.nspname, namespace.nspacl, namespace.nspowner
    FROM pg_catalog.pg_namespace namespace
    WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\'
  LOOP
    IF pg_catalog.has_schema_privilege(session_user, candidate.oid, 'USAGE') IS DISTINCT FROM
         (candidate.oid = ANY(allowed_runtime_schemas)) OR
       pg_catalog.has_schema_privilege(session_user, candidate.oid, 'CREATE') OR
       pg_catalog.has_schema_privilege(owner_role.rolname, candidate.oid, 'USAGE') IS DISTINCT FROM
         (candidate.oid = ANY(allowed_owner_schemas)) OR
       pg_catalog.has_schema_privilege(owner_role.rolname, candidate.oid, 'CREATE') IS DISTINCT FROM
         (candidate.nspname = 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2') OR
       EXISTS (
         SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
           candidate.nspacl, pg_catalog.acldefault('n', candidate.nspowner)
         )) acl
         WHERE acl.grantee = 0 AND acl.privilege_type IN ('USAGE','CREATE')
       ) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence schema ACL drifted';
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace namespace
    WHERE namespace.nspname !~ '^pg_' AND namespace.nspname <> 'information_schema' AND
      pg_catalog.has_schema_privilege(session_user, namespace.oid, 'CREATE')
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence cross-schema CREATE drifted';
  END IF;

  FOR candidate IN
    SELECT relation.oid, relation.relkind, namespace.nspname
    FROM pg_catalog.pg_class relation
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
      relation.relkind IN ('r','p','v','m','f','S')
  LOOP
    IF candidate.relkind = 'S' THEN
      IF pg_catalog.has_sequence_privilege(session_user, candidate.oid, 'USAGE') OR
         pg_catalog.has_sequence_privilege(session_user, candidate.oid, 'SELECT') OR
         pg_catalog.has_sequence_privilege(session_user, candidate.oid, 'UPDATE') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence runtime sequence ACL drifted';
      END IF;
    ELSE
      IF pg_catalog.has_table_privilege(session_user, candidate.oid, 'SELECT') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'INSERT') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'UPDATE') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'DELETE') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'TRUNCATE') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'REFERENCES') OR
         pg_catalog.has_table_privilege(session_user, candidate.oid, 'TRIGGER') OR
         pg_catalog.has_any_column_privilege(session_user, candidate.oid, 'SELECT') OR
         pg_catalog.has_any_column_privilege(session_user, candidate.oid, 'INSERT') OR
         pg_catalog.has_any_column_privilege(session_user, candidate.oid, 'UPDATE') OR
         pg_catalog.has_any_column_privilege(session_user, candidate.oid, 'REFERENCES') THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence runtime relation ACL drifted';
      END IF;
      IF candidate.nspname <> 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2' AND (
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'SELECT') OR
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'INSERT') OR
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'UPDATE') OR
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'DELETE') OR
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'TRUNCATE') OR
           pg_catalog.has_table_privilege(owner_role.rolname, candidate.oid, 'TRIGGER') OR
           pg_catalog.has_any_column_privilege(owner_role.rolname, candidate.oid, 'SELECT') OR
           pg_catalog.has_any_column_privilege(owner_role.rolname, candidate.oid, 'INSERT') OR
           pg_catalog.has_any_column_privilege(owner_role.rolname, candidate.oid, 'UPDATE')
         ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence owner relation ACL drifted';
      END IF;
    END IF;
  END LOOP;

  IF expected_mode = 'FENCED_DISPATCHER' THEN
    allowed_functions := ARRAY[
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_arm_authority_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.insert_or_load_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text,bytea,text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.begin_armed_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text)')::oid
    ];
  ELSE
    IF admission_schema IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'consumption authority missing';
    END IF;
    allowed_functions := ARRAY[
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)')::oid
    ];
  END IF;
  allowed_owner_functions := ARRAY[
    pg_catalog.to_regprocedure(
      'w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(text,text,text,text,text,text,text,text,text,text,text,bigint)')::oid
  ];
  IF admission_schema IS NOT NULL THEN
    allowed_owner_functions := allowed_owner_functions || ARRAY[
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,bigint,text,text)')::oid
    ];
  END IF;
  IF restore_schema IS NOT NULL THEN
    allowed_owner_functions := allowed_owner_functions || ARRAY[
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(text)')::oid,
      pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_restore_v2.is_enabled_current_v2(text)')::oid
    ];
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_functions) AS allowed(function_oid)
    WHERE function_oid IS NULL
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_owner_functions) AS allowed(function_oid)
    WHERE function_oid IS NULL
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence function allowlist missing';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_functions) AS allowed(function_oid)
    WHERE NOT pg_catalog.has_function_privilege(session_user, function_oid, 'EXECUTE')
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.unnest(allowed_owner_functions) AS allowed(function_oid)
    WHERE NOT pg_catalog.has_function_privilege(owner_role.rolname, function_oid, 'EXECUTE')
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence required function grant missing';
  END IF;
  SELECT procedure.oid::regprocedure::text AS signature INTO candidate
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
    procedure.proacl, pg_catalog.acldefault('f', procedure.proowner)
  )) acl
  WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
    acl.privilege_type = 'EXECUTE' AND acl.grantee IN (0, login_role.oid) AND
    NOT procedure.oid = ANY(allowed_functions)
  LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence runtime function ACL drifted',
      DETAIL = candidate.signature;
  END IF;
  SELECT procedure.oid::regprocedure::text AS signature INTO candidate
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
    procedure.proacl, pg_catalog.acldefault('f', procedure.proowner)
  )) acl
  WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
    namespace.nspname <> 'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2' AND
    acl.privilege_type = 'EXECUTE' AND acl.grantee IN (0, owner_role.oid) AND
    NOT procedure.oid = ANY(allowed_owner_functions)
  LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence owner function ACL drifted',
      DETAIL = candidate.signature;
  END IF;
  SELECT procedure.oid::regprocedure::text AS signature INTO candidate
  FROM pg_catalog.pg_proc procedure
  JOIN pg_catalog.pg_namespace namespace ON namespace.oid = procedure.pronamespace
  CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
    procedure.proacl, pg_catalog.acldefault('f', procedure.proowner)
  )) acl
  WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
    acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
  LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence PUBLIC function ACL drifted',
      DETAIL = candidate.signature;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_default_acl defaults
    WHERE defaults.defaclrole = owner_role.oid AND defaults.defaclnamespace = 0 AND
      defaults.defaclobjtype = 'f' AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(COALESCE(
          defaults.defaclacl, pg_catalog.acldefault('f', owner_role.oid)
        )) acl WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
      )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_default_acl defaults
    CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(
      defaults.defaclacl,
      pg_catalog.acldefault(defaults.defaclobjtype, defaults.defaclrole)
    )) acl
    WHERE defaults.defaclrole = owner_role.oid AND acl.grantee <> owner_role.oid
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence default ACL drifted';
  END IF;

  -- This is deliberately the first authority-bearing row lock. Every catalog
  -- and ACL invariant above must pass before the runtime binding is touched.
  SELECT * INTO binding
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT FOUND OR NOT binding.active OR
     binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fenced runtime binding mismatch';
  END IF;
EXCEPTION WHEN NO_DATA_FOUND THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'fence ACL authority missing';
END
$fn$;

-- This owner-only nested loader is the sole bridge to the older raw endpoint
-- primitive. Runtime roles cannot EXECUTE it directly.
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._load_endpoint_snapshot_v2(
  expected_principal text, expected_mode text, requested_durable_intent_sha256 text,
  requested_intent_id text, requested_effect_id text, requested_principal text,
  requested_witness_namespace text, requested_operation text,
  requested_idempotency_key text, requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text, requested_policy_revision bigint
) RETURNS SETOF w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.endpoint_snapshot_v2
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_fence_runtime_v2(
    expected_principal, expected_mode
  );
  RETURN QUERY SELECT *
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(
    expected_principal, 'DISPATCHER', requested_durable_intent_sha256,
    requested_intent_id, requested_effect_id, requested_principal,
    requested_witness_namespace, requested_operation, requested_idempotency_key,
    requested_mutation_request_sha256, requested_endpoint_manifest_sha256,
    requested_policy_revision
  );
END
$fn$;

-- Arm exposes only the canonical durable intent/request and current root
-- comparators needed to construct ProtectedArmAuthorityV2. CA, certificate,
-- locator, and path material remain behind the owner-only loader until exact
-- ARMED has been reloaded in the callback transaction.
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_arm_authority_v2(
  expected_principal text, expected_mode text, requested_durable_intent_sha256 text,
  requested_intent_id text, requested_effect_id text, requested_principal text,
  requested_witness_namespace text, requested_operation text,
  requested_idempotency_key text, requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text, requested_policy_revision bigint
) RETURNS TABLE(
  durable_intent_sha256 text, intent_id text, effect_id text, principal_id text,
  witness_namespace text, operation text, idempotency_key text,
  mutation_request_sha256 text, endpoint_manifest_sha256 text, policy_revision bigint,
  canonical_intent_raw bytea, canonical_request_raw bytea,
  current_witness_policy_sha256 text, current_principal_binding_sha256 text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE endpoint w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.endpoint_snapshot_v2;
BEGIN
  SELECT * INTO STRICT endpoint
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._load_endpoint_snapshot_v2(
    expected_principal, expected_mode, requested_durable_intent_sha256,
    requested_intent_id, requested_effect_id, requested_principal,
    requested_witness_namespace, requested_operation, requested_idempotency_key,
    requested_mutation_request_sha256, requested_endpoint_manifest_sha256,
    requested_policy_revision
  );
  RETURN QUERY SELECT
    endpoint.durable_intent_sha256::text, endpoint.intent_id::text,
    endpoint.effect_id::text, endpoint.principal_id::text,
    endpoint.witness_namespace::text, endpoint.operation,
    endpoint.idempotency_key::text, endpoint.mutation_request_sha256::text,
    endpoint.endpoint_manifest_sha256::text, endpoint.policy_revision,
    endpoint.canonical_intent_raw, endpoint.canonical_request_raw,
    endpoint.current_witness_policy_sha256::text,
    endpoint.current_principal_binding_sha256::text;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.insert_or_load_armed_fence_v2(
  expected_principal text, expected_mode text, requested_durable_intent_sha256 text,
  requested_intent_id text, requested_effect_id text, requested_principal text,
  requested_witness_namespace text, requested_operation text,
  requested_idempotency_key text, requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text, requested_policy_revision bigint,
  requested_current_witness_policy_sha256 text,
  requested_fence_spec_raw bytea, requested_fence_spec_sha256 text,
  requested_armed_fence_raw bytea, requested_armed_fence_sha256 text
) RETURNS TABLE(disposition text, phase text, armed_fence_raw bytea, armed_fence_sha256 text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE endpoint record;
DECLARE spec_document jsonb;
DECLARE armed_document jsonb;
DECLARE inserted_sha text;
DECLARE by_intent w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  -- Repeat the complete protected load so direct SQL invocation cannot skip it.
  SELECT * INTO STRICT endpoint
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._load_endpoint_snapshot_v2(
    expected_principal, expected_mode, requested_durable_intent_sha256,
    requested_intent_id, requested_effect_id, requested_principal,
    requested_witness_namespace, requested_operation, requested_idempotency_key,
    requested_mutation_request_sha256, requested_endpoint_manifest_sha256,
    requested_policy_revision
  );
  IF requested_current_witness_policy_sha256 IS DISTINCT FROM
       endpoint.current_witness_policy_sha256 OR
     octet_length(requested_fence_spec_raw) NOT BETWEEN 2 AND 16384 OR
     octet_length(requested_armed_fence_raw) NOT BETWEEN 2 AND 16384 OR
     requested_fence_spec_sha256 IS DISTINCT FROM encode(sha256(requested_fence_spec_raw), 'hex') OR
     requested_armed_fence_sha256 IS DISTINCT FROM encode(sha256(requested_armed_fence_raw), 'hex') THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'fence digest/current authority conflict';
  END IF;
  spec_document := convert_from(requested_fence_spec_raw, 'UTF8')::jsonb;
  armed_document := convert_from(requested_armed_fence_raw, 'UTF8')::jsonb;
  IF spec_document IS DISTINCT FROM jsonb_build_object(
       'schema', 'w2cpay.finality-anchor-witness-dispatch-fence-spec.v2',
       'durable_intent_sha256', requested_durable_intent_sha256,
       'intent_id', requested_intent_id, 'effect_id', requested_effect_id,
       'principal_id', requested_principal, 'witness_namespace', requested_witness_namespace,
       'operation', requested_operation, 'idempotency_key', requested_idempotency_key,
       'mutation_request_sha256', requested_mutation_request_sha256,
       'witness_endpoint_manifest_sha256', requested_endpoint_manifest_sha256,
       'witness_policy_revision', requested_policy_revision
     ) OR armed_document IS DISTINCT FROM jsonb_build_object(
       'schema', 'w2cpay.finality-anchor-witness-dispatch-fence-identity.v2',
       'durable_intent_sha256', requested_durable_intent_sha256,
       'intent_id', requested_intent_id, 'effect_id', requested_effect_id,
       'principal_id', requested_principal, 'witness_namespace', requested_witness_namespace,
       'operation', requested_operation, 'idempotency_key', requested_idempotency_key,
       'mutation_request_sha256', requested_mutation_request_sha256,
       'witness_endpoint_manifest_sha256', requested_endpoint_manifest_sha256,
       'witness_policy_revision', requested_policy_revision,
       'current_witness_policy_sha256', requested_current_witness_policy_sha256
     ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'non-exact canonical fence fields';
  END IF;

  INSERT INTO w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(
    armed_fence_sha256, armed_fence_raw, fence_spec_sha256, fence_spec_raw, phase,
    durable_intent_sha256, intent_id, effect_id, principal_id, witness_namespace,
    operation, idempotency_key, mutation_request_sha256, endpoint_manifest_sha256,
    policy_revision, current_witness_policy_sha256, principal_binding_sha256,
    server_ca_generation, server_ca_bundle_sha256, mapping_generation,
    client_certificate_spki_sha256
  ) VALUES (
    requested_armed_fence_sha256, requested_armed_fence_raw,
    requested_fence_spec_sha256, requested_fence_spec_raw, 'ARMED',
    requested_durable_intent_sha256, requested_intent_id, requested_effect_id,
    requested_principal, requested_witness_namespace, requested_operation,
    requested_idempotency_key, requested_mutation_request_sha256,
    requested_endpoint_manifest_sha256, requested_policy_revision,
    requested_current_witness_policy_sha256, endpoint.current_principal_binding_sha256,
    endpoint.server_ca_generation, endpoint.server_ca_bundle_sha256,
    endpoint.mapping_generation, endpoint.mapping_client_spki_sha256
  ) ON CONFLICT DO NOTHING
  RETURNING dispatch_fences.armed_fence_sha256 INTO inserted_sha;

  -- The three advisory domains acquired by the nested load serialize each
  -- missing-row path. Fence rows are deliberately the last row-family locks.
  SELECT * INTO by_intent
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.intent_id = requested_intent_id FOR UPDATE;
  SELECT * INTO by_effect
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.effect_id = requested_effect_id FOR UPDATE;
  SELECT * INTO by_request
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.principal_id = requested_principal AND
        dispatch_fences.idempotency_key = requested_idempotency_key FOR UPDATE;
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(by_intent);
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(by_effect);
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(by_request);
  IF by_intent.armed_fence_sha256 IS NULL OR by_effect.armed_fence_sha256 IS NULL OR
     by_request.armed_fence_sha256 IS NULL OR
     by_intent IS DISTINCT FROM by_effect OR
     by_intent IS DISTINCT FROM by_request OR
     by_intent.armed_fence_sha256 IS DISTINCT FROM by_effect.armed_fence_sha256 OR
     by_intent.armed_fence_sha256 IS DISTINCT FROM by_request.armed_fence_sha256 OR
     by_intent.phase IS DISTINCT FROM 'ARMED' OR
     by_intent.armed_fence_sha256 IS DISTINCT FROM requested_armed_fence_sha256 OR
     by_intent.armed_fence_raw IS DISTINCT FROM requested_armed_fence_raw OR
     by_intent.fence_spec_sha256 IS DISTINCT FROM requested_fence_spec_sha256 OR
     by_intent.fence_spec_raw IS DISTINCT FROM requested_fence_spec_raw OR
     by_intent.durable_intent_sha256 IS DISTINCT FROM requested_durable_intent_sha256 OR
     by_intent.intent_id IS DISTINCT FROM requested_intent_id OR
     by_intent.effect_id IS DISTINCT FROM requested_effect_id OR
     by_intent.principal_id IS DISTINCT FROM requested_principal OR
     by_intent.witness_namespace IS DISTINCT FROM requested_witness_namespace OR
     by_intent.operation IS DISTINCT FROM requested_operation OR
     by_intent.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     by_intent.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     by_intent.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     by_intent.policy_revision IS DISTINCT FROM requested_policy_revision OR
     by_intent.current_witness_policy_sha256 IS DISTINCT FROM requested_current_witness_policy_sha256 OR
     by_intent.principal_binding_sha256 IS DISTINCT FROM endpoint.current_principal_binding_sha256 OR
     by_intent.server_ca_generation IS DISTINCT FROM endpoint.server_ca_generation OR
     by_intent.server_ca_bundle_sha256 IS DISTINCT FROM endpoint.server_ca_bundle_sha256 OR
     by_intent.mapping_generation IS DISTINCT FROM endpoint.mapping_generation OR
     by_intent.client_certificate_spki_sha256 IS DISTINCT FROM endpoint.mapping_client_spki_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'armed fence association conflict';
  END IF;
  RETURN QUERY SELECT
    CASE WHEN inserted_sha IS NULL THEN 'EXISTING_ARMED' ELSE 'NEW_ARMED' END,
    by_intent.phase, by_intent.armed_fence_raw, by_intent.armed_fence_sha256::text;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.begin_armed_current_endpoint_dispatch_v2(
  expected_principal text, expected_mode text, requested_durable_intent_sha256 text,
  requested_intent_id text, requested_effect_id text, requested_principal text,
  requested_witness_namespace text, requested_operation text,
  requested_idempotency_key text, requested_mutation_request_sha256 text,
  requested_endpoint_manifest_sha256 text, requested_policy_revision bigint,
  requested_current_witness_policy_sha256 text,
  requested_armed_fence_raw bytea, requested_armed_fence_sha256 text
) RETURNS TABLE(
  durable_intent_sha256 text, intent_id text, effect_id text, principal_id text,
  witness_namespace text, operation text, idempotency_key text,
  mutation_request_sha256 text, endpoint_manifest_sha256 text, policy_revision bigint,
  canonical_intent_raw bytea, canonical_request_raw bytea,
  current_witness_policy_sha256 text, current_principal_binding_sha256 text,
  https_authority text, server_name text, alpn text, server_spki_sha256 text,
  server_ca_bundle_sha256 text, server_ca_generation bigint, client_principal_id text,
  client_certificate_spki_sha256 text, client_spki_mapping_generation bigint,
  manifest_witness_namespace text, manifest_witness_policy_sha256 text,
  prepare_path text, finalize_path text, resolve_path text, manifest_raw bytea,
  manifest_sha256 text, canonical_server_ca_bundle_raw bytea, credential_locator text,
  mapping_principal_id text, mapping_generation bigint, mapping_client_spki_sha256 text,
  client_certificate_chain_der bytea[], fence_phase text, armed_fence_raw bytea,
  armed_fence_sha256 text, fence_principal_binding_sha256 text,
  fence_server_ca_generation bigint, fence_server_ca_bundle_sha256 text,
  fence_mapping_generation bigint, fence_client_spki_sha256 text
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE endpoint record;
DECLARE fence w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences%ROWTYPE;
BEGIN
  SELECT * INTO STRICT endpoint
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._load_endpoint_snapshot_v2(
    expected_principal, expected_mode, requested_durable_intent_sha256,
    requested_intent_id, requested_effect_id, requested_principal,
    requested_witness_namespace, requested_operation, requested_idempotency_key,
    requested_mutation_request_sha256, requested_endpoint_manifest_sha256,
    requested_policy_revision
  );
  -- Exact ARMED is the last row-family lock and remains held through the Go
  -- provider/callback/rollback transaction.
  SELECT * INTO fence
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.armed_fence_sha256 = requested_armed_fence_sha256
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'exact ARMED endpoint unavailable';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_armed_fence_row_v2(fence);
  IF fence.phase IS DISTINCT FROM 'ARMED' OR
     fence.armed_fence_raw IS DISTINCT FROM requested_armed_fence_raw OR
     fence.armed_fence_sha256 IS DISTINCT FROM encode(sha256(requested_armed_fence_raw), 'hex') OR
     fence.durable_intent_sha256 IS DISTINCT FROM requested_durable_intent_sha256 OR
     fence.intent_id IS DISTINCT FROM requested_intent_id OR
     fence.effect_id IS DISTINCT FROM requested_effect_id OR
     fence.principal_id IS DISTINCT FROM requested_principal OR
     fence.witness_namespace IS DISTINCT FROM requested_witness_namespace OR
     fence.operation IS DISTINCT FROM requested_operation OR
     fence.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     fence.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     fence.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     fence.policy_revision IS DISTINCT FROM requested_policy_revision OR
     fence.current_witness_policy_sha256 IS DISTINCT FROM requested_current_witness_policy_sha256 OR
     fence.current_witness_policy_sha256 IS DISTINCT FROM endpoint.current_witness_policy_sha256 OR
     fence.principal_binding_sha256 IS DISTINCT FROM endpoint.current_principal_binding_sha256 OR
     fence.server_ca_generation IS DISTINCT FROM endpoint.server_ca_generation OR
     fence.server_ca_bundle_sha256 IS DISTINCT FROM endpoint.server_ca_bundle_sha256 OR
     fence.mapping_generation IS DISTINCT FROM endpoint.mapping_generation OR
     fence.client_certificate_spki_sha256 IS DISTINCT FROM endpoint.mapping_client_spki_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2101', MESSAGE = 'exact ARMED endpoint unavailable';
  END IF;
  RETURN QUERY SELECT
    endpoint.durable_intent_sha256::text, endpoint.intent_id::text,
    endpoint.effect_id::text, endpoint.principal_id::text,
    endpoint.witness_namespace::text, endpoint.operation,
    endpoint.idempotency_key::text, endpoint.mutation_request_sha256::text,
    endpoint.endpoint_manifest_sha256::text, endpoint.policy_revision,
    endpoint.canonical_intent_raw, endpoint.canonical_request_raw,
    endpoint.current_witness_policy_sha256::text,
    endpoint.current_principal_binding_sha256::text,
    endpoint.https_authority, endpoint.server_name, endpoint.alpn,
    endpoint.server_spki_sha256::text, endpoint.server_ca_bundle_sha256::text,
    endpoint.server_ca_generation, endpoint.client_principal_id::text,
    endpoint.client_certificate_spki_sha256::text,
    endpoint.client_spki_mapping_generation,
    endpoint.manifest_witness_namespace::text,
    endpoint.manifest_witness_policy_sha256::text,
    endpoint.prepare_path, endpoint.finalize_path, endpoint.resolve_path,
    endpoint.manifest_raw, endpoint.manifest_sha256::text,
    endpoint.canonical_server_ca_bundle_raw, endpoint.credential_locator::text,
    endpoint.mapping_principal_id::text, endpoint.mapping_generation,
    endpoint.mapping_client_spki_sha256::text,
    endpoint.client_certificate_chain_der,
    fence.phase, fence.armed_fence_raw, fence.armed_fence_sha256::text,
    fence.principal_binding_sha256::text, fence.server_ca_generation,
    fence.server_ca_bundle_sha256::text, fence.mapping_generation,
    fence.client_certificate_spki_sha256::text;
END
$fn$;

-- These owner-only guards are called only after the compatible protected
-- writer has acquired its root or CA lock. They lock matching ARMED rows so a
-- concurrent terminal transition (future, not present here) cannot race.
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(
  requested_principal text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
  PERFORM 1
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.principal_id = requested_principal AND phase = 'ARMED'
  FOR SHARE;
  IF FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2103', MESSAGE = 'principal has active dispatch fence';
  END IF;
  RETURN true;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_ca_v2(
  requested_generation bigint,
  requested_bundle_sha256 text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
  PERFORM 1
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
  WHERE dispatch_fences.server_ca_generation = requested_generation AND
        dispatch_fences.server_ca_bundle_sha256 = requested_bundle_sha256 AND
        phase = 'ARMED'
  FOR SHARE;
  IF FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2103', MESSAGE = 'CA has active dispatch fence';
  END IF;
  RETURN true;
END
$fn$;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;

RESET ROLE;
RESET search_path;

-- Replace the only existing authority writer with a root-first compatible
-- fenced variant. There is no CA/mapping rotation writer in the base
-- candidates; those remain STOP and receive no runtime EXECUTE here.
SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2
  TO w2cpay_fa_witness_intent_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(text),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_ca_v2(bigint,text)
  TO w2cpay_fa_witness_intent_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(
  expected_principal text,
  expected_effect_id text,
  expected_policy_revision bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE pre_intent_id text;
DECLARE pre_idempotency_key text;
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE next_revision bigint;
BEGIN
  -- An unlocked pre-read derives advisory identities only. Locked rows below
  -- are rechecked before any mutation.
  SELECT intent_id, idempotency_key INTO pre_intent_id, pre_idempotency_key
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_id = expected_effect_id AND principal_id = expected_principal;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'effect unavailable';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    pre_intent_id, expected_effect_id, expected_principal, pre_idempotency_key
  );
  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = expected_principal FOR UPDATE;
  SELECT * INTO effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_id = expected_effect_id FOR UPDATE;
  IF root.principal_id IS NULL OR effect.effect_id IS NULL OR NOT effect.active OR
     effect.intent_id IS DISTINCT FROM pre_intent_id OR
     effect.principal_id IS DISTINCT FROM expected_principal OR
     effect.idempotency_key IS DISTINCT FROM pre_idempotency_key OR
     root.current_policy_revision IS DISTINCT FROM expected_policy_revision OR
     root.current_policy_revision >= 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'revocation authority conflict';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(
    expected_principal
  );
  next_revision := root.current_policy_revision + 1;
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

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(text,text,bigint)
  FROM PUBLIC,
  w2cpay_fa_witness_intent_pg_v2_creator_a,
  w2cpay_fa_witness_intent_pg_v2_creator_b,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b;

RESET ROLE;

-- Activate the runtime only after the compatible writer is installed and all
-- old writer/raw-dispatch execution has been revoked. A live installer cannot
-- create ARMED while the legacy revoker is still callable.
SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
INSERT INTO w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings(
  database_role, principal_id, runtime_mode, active
) VALUES
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a', 'principal.candidate', 'FENCED_DISPATCHER', true),
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b', 'principal.other', 'FENCED_DISPATCHER', true),
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a', 'principal.candidate', 'FENCE_CONSUMPTION', false),
  ('w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_b', 'principal.other', 'FENCE_CONSUMPTION', false);
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_arm_authority_v2(
    text,text,text,text,text,text,text,text,text,text,text,bigint
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.insert_or_load_armed_fence_v2(
    text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text,bytea,text
  ),
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.begin_armed_current_endpoint_dispatch_v2(
    text,text,text,text,text,text,text,text,text,text,text,bigint,text,bytea,text
  ) TO
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_fence_pg_v2_dispatcher_b;
RESET ROLE;

-- There is intentionally no consumption/terminal function and no shadow or
-- copied StoredConsumption relation in this schema.
