\set ON_ERROR_STOP on

-- ISOLATED, NON-PRODUCTION ADD-ON CANDIDATE ONLY.
-- Load finality_anchor_witness_intent_pg_v2/candidate.sql first. This file is
-- not a migration and grants no Workflow or production command access.

DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_witness_intent_pg_v2') IS NULL OR
     NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles
       WHERE rolname = 'w2cpay_fa_witness_intent_pg_v2_owner'
     ) THEN
    RAISE EXCEPTION 'witness intent pg v2 candidate must be loaded first';
  END IF;
END
$precondition$;

DO $roles$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_fa_witness_dispatch_pg_v2_owner'
  ) THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_pg_v2_owner
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a'
  ) THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a
      LOGIN PASSWORD 'candidate-dispatcher-a-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
  ) THEN
    CREATE ROLE w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b
      LOGIN PASSWORD 'candidate-dispatcher-b-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE w2cpay_fa_witness_dispatch_pg_v2_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $role_membership$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_witness_dispatch_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_witness_dispatch_pg_v2_owner',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
      'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
    )
  ) THEN
    RAISE EXCEPTION 'candidate dispatcher roles must not inherit role membership';
  END IF;
END
$role_membership$;

DO $database_acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format(
    'REVOKE TEMPORARY ON DATABASE %I FROM %I, %I',
    current_database(),
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a',
    'w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b'
  );
END
$database_acl$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_dispatch_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  AUTHORIZATION w2cpay_fa_witness_dispatch_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 TO
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b;

-- Cross-schema authority is deliberately narrow. The dispatch owner cannot
-- mutate any base intent table and runtime logins receive none of these grants.
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;

CREATE OR REPLACE FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(
    expected_principal text,
    requested_effect_id text,
    requested_manifest_sha256 text
  ) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE ca_generation
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations%ROWTYPE;
BEGIN
  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE policy_roots.principal_id = expected_principal
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch root row unavailable';
  END IF;
  SELECT * INTO effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_authorizations.effect_id = requested_effect_id
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch effect row unavailable';
  END IF;
  SELECT * INTO manifest
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  WHERE endpoint_manifests.manifest_sha256 = requested_manifest_sha256
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'dispatch manifest row unavailable';
  END IF;
  SELECT * INTO ca_generation
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
  WHERE server_ca_generations.server_ca_generation = manifest.server_ca_generation AND
        server_ca_generations.server_ca_bundle_sha256 = manifest.server_ca_bundle_sha256
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'dispatch CA row unavailable';
  END IF;
  RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
    requested_intent_id text,
    requested_effect_id text,
    expected_principal text,
    requested_idempotency_key text
  ) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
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
  WHERE durable_intents.principal_id = expected_principal AND
        durable_intents.idempotency_key = requested_idempotency_key
  FOR SHARE;
  IF by_intent.intent_id IS NULL OR by_effect.intent_id IS NULL OR
     by_request.intent_id IS NULL OR
     by_intent.intent_id IS DISTINCT FROM by_effect.intent_id OR
     by_intent.intent_id IS DISTINCT FROM by_request.intent_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'dispatch durable rows unavailable';
  END IF;
  RETURN true;
END
$fn$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(
    text, text, text
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
    text, text, text, text
  ) FROM PUBLIC;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  TO w2cpay_fa_witness_dispatch_pg_v2_owner;
GRANT SELECT ON
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations,
  w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
  w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
  w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  TO w2cpay_fa_witness_dispatch_pg_v2_owner;
GRANT REFERENCES ON
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations,
  w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  TO w2cpay_fa_witness_dispatch_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text, text, text, text),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(
    text, text, text
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
    text, text, text, text
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(
    w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  ),
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea),
  w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(text, bytea)
  TO w2cpay_fa_witness_dispatch_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
SET search_path = pg_catalog;

ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  REVOKE ALL ON SEQUENCES FROM PUBLIC;

CREATE DOMAIN w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2 AS text
  CHECK (length(VALUE) BETWEEN 3 AND 256 AND VALUE ~ '^[a-z0-9][a-z0-9._-]+$');

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
  certificate_chain bytea[]
) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $fn$
DECLARE certificate_der bytea;
DECLARE total_bytes bigint := 0;
BEGIN
  IF array_ndims(certificate_chain) IS DISTINCT FROM 1 OR
     cardinality(certificate_chain) NOT BETWEEN 1 AND 16 OR
     array_position(certificate_chain, NULL::bytea) IS NOT NULL THEN
    RETURN false;
  END IF;
  FOREACH certificate_der IN ARRAY certificate_chain LOOP
    IF octet_length(certificate_der) NOT BETWEEN 1 AND 262144 THEN
      RETURN false;
    END IF;
    total_bytes := total_bytes + octet_length(certificate_der);
    IF total_bytes > 262144 THEN
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
END
$fn$;

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings (
  database_role name PRIMARY KEY,
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL UNIQUE,
  runtime_mode text NOT NULL CHECK (runtime_mode = 'DISPATCHER'),
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials (
  server_ca_generation bigint NOT NULL
    CHECK (server_ca_generation BETWEEN 1 AND 9223372036854775807),
  server_ca_bundle_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  canonical_server_ca_bundle_raw bytea NOT NULL
    CHECK (octet_length(canonical_server_ca_bundle_raw) BETWEEN 2 AND 262144),
  PRIMARY KEY (server_ca_generation, server_ca_bundle_sha256),
  FOREIGN KEY (server_ca_generation, server_ca_bundle_sha256)
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations(
      server_ca_generation, server_ca_bundle_sha256
    ),
  CHECK (server_ca_bundle_sha256 =
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(canonical_server_ca_bundle_raw))
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations (
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 NOT NULL,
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
    REFERENCES w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(principal_id)
);

CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings (
  principal_id w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2 PRIMARY KEY,
  mapping_generation bigint NOT NULL
    CHECK (mapping_generation BETWEEN 1 AND 9223372036854775807),
  client_certificate_spki_sha256
    w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2 NOT NULL,
  active boolean NOT NULL DEFAULT true,
  FOREIGN KEY (principal_id, mapping_generation, client_certificate_spki_sha256)
    REFERENCES w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(
      principal_id, mapping_generation, client_certificate_spki_sha256
    )
);

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = 'P2002',
    MESSAGE = format('%I.%I is immutable', TG_TABLE_SCHEMA, TG_TABLE_NAME);
END
$fn$;

CREATE TRIGGER immutable_server_ca_materials
  BEFORE UPDATE OR DELETE
  ON w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();
CREATE TRIGGER immutable_client_credential_generations
  BEFORE UPDATE OR DELETE
  ON w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();
CREATE TRIGGER immutable_current_client_spki_mappings
  BEFORE UPDATE OR DELETE
  ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._assert_dispatch_runtime_v2(
  expected_principal text,
  expected_mode text
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE binding
  w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings%ROWTYPE;
DECLARE login_role pg_catalog.pg_roles%ROWTYPE;
DECLARE dispatch_owner pg_catalog.pg_roles%ROWTYPE;
DECLARE relation_name text;
DECLARE function_name text;
BEGIN
  IF current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' OR
     current_setting('lock_timeout')::interval > interval '3 seconds' OR
     current_setting('statement_timeout')::interval > interval '4 seconds' OR
     current_setting('idle_in_transaction_session_timeout')::interval <= interval '60 seconds' OR
     expected_mode IS DISTINCT FROM 'DISPATCHER' THEN
    RAISE EXCEPTION USING ERRCODE = '25001', MESSAGE = 'invalid dispatch transaction mode';
  END IF;
  SELECT * INTO binding
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings
  WHERE database_role = session_user::name
  FOR SHARE;
  IF NOT FOUND OR NOT binding.active OR
     binding.principal_id IS DISTINCT FROM expected_principal OR
     binding.runtime_mode IS DISTINCT FROM expected_mode THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch runtime binding mismatch';
  END IF;
  SELECT * INTO login_role
  FROM pg_catalog.pg_roles
  WHERE rolname = session_user;
  IF NOT FOUND OR NOT login_role.rolcanlogin OR login_role.rolsuper OR
     login_role.rolcreatedb OR login_role.rolcreaterole OR
     login_role.rolreplication OR login_role.rolbypassrls OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_auth_members membership
       WHERE membership.member = login_role.oid OR membership.roleid = login_role.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch login role drifted';
  END IF;
  IF has_database_privilege(session_user, current_database(), 'TEMP') OR
     has_schema_privilege(
       session_user, 'w2cpay_finality_anchor_witness_intent_pg_v2', 'USAGE'
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch login ACL drifted';
  END IF;
  FOREACH relation_name IN ARRAY ARRAY[
    'w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations',
    'w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests',
    'w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots',
    'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
    'w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings'
  ] LOOP
    IF has_table_privilege(session_user, relation_name, 'SELECT') OR
       has_table_privilege(session_user, relation_name, 'INSERT') OR
       has_table_privilege(session_user, relation_name, 'UPDATE') OR
       has_table_privilege(session_user, relation_name, 'DELETE') OR
       has_table_privilege(session_user, relation_name, 'TRUNCATE') OR
       has_table_privilege(session_user, relation_name, 'REFERENCES') OR
       has_table_privilege(session_user, relation_name, 'TRIGGER') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch login relation ACL drifted';
    END IF;
  END LOOP;
  FOREACH function_name IN ARRAY ARRAY[
    'w2cpay_finality_anchor_witness_intent_pg_v2.begin_creation_v2(text,text,text,text,text)',
    'w2cpay_finality_anchor_witness_intent_pg_v2.load_current_authority_v2(text,text,text,text,text,text,text,text,text,bytea)',
    'w2cpay_finality_anchor_witness_intent_pg_v2.insert_or_load_resolve_only_v2(text,text,text,text,text,text,text,text,text,bytea,text,bigint,text,text,bytea)',
    'w2cpay_finality_anchor_witness_intent_pg_v2.revoke_effect_authorization_v2(text,text,bigint)',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(text,text,text,text)',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(text,text,text)',
    'w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(text,text,text,text)',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2._assert_dispatch_runtime_v2(text,text)',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2._deny_change_v2()',
    'w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(bytea[])'
  ] LOOP
    IF has_function_privilege(session_user, function_name, 'EXECUTE') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch login helper ACL drifted';
    END IF;
  END LOOP;

  SELECT * INTO dispatch_owner
  FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_fa_witness_dispatch_pg_v2_owner';
  IF NOT FOUND OR dispatch_owner.rolcanlogin OR dispatch_owner.rolsuper OR
     dispatch_owner.rolcreatedb OR dispatch_owner.rolcreaterole OR
     dispatch_owner.rolreplication OR dispatch_owner.rolbypassrls OR EXISTS (
       SELECT 1
       FROM pg_catalog.pg_auth_members membership
       WHERE membership.member = dispatch_owner.oid OR membership.roleid = dispatch_owner.oid
     ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch owner role drifted';
  END IF;
  FOREACH relation_name IN ARRAY ARRAY[
    'w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations',
    'w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests',
    'w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots',
    'w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations',
    'w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents'
  ] LOOP
    IF has_table_privilege(dispatch_owner.rolname, relation_name, 'INSERT') OR
       has_table_privilege(dispatch_owner.rolname, relation_name, 'UPDATE') OR
       has_table_privilege(dispatch_owner.rolname, relation_name, 'DELETE') OR
       has_table_privilege(dispatch_owner.rolname, relation_name, 'TRUNCATE') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'dispatch owner base DML drifted';
    END IF;
  END LOOP;
END
$fn$;

-- Sole runtime entry point. Lock order is frozen and matches the base creator:
-- runtime binding -> sorted three-domain advisory barrier -> root -> effect ->
-- manifest -> CA generation/material -> current mapping/credential generation
-- -> durable intent/effect/(principal,idempotency) associations.
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(
  expected_principal text,
  expected_mode text,
  requested_durable_intent_sha256 text,
  requested_intent_id text,
  requested_effect_id text,
  requested_principal text,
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
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE effect w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE ca_generation
  w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations%ROWTYPE;
DECLARE ca_material
  w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials%ROWTYPE;
DECLARE current_mapping
  w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings%ROWTYPE;
DECLARE credential
  w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations%ROWTYPE;
DECLARE by_intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_effect w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE by_request w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE certificate_der bytea;
DECLARE certificate_bytes bigint := 0;
BEGIN
  PERFORM set_config('lock_timeout', '3s', true);
  PERFORM set_config('statement_timeout', '4s', true);
  PERFORM set_config('idle_in_transaction_session_timeout', '70s', true);
  PERFORM set_config('synchronous_commit', 'on', true);

  -- The binding row is deliberately locked before the advisory barrier.
  PERFORM w2cpay_finality_anchor_witness_dispatch_pg_v2._assert_dispatch_runtime_v2(
    expected_principal, expected_mode
  );
  IF requested_principal IS DISTINCT FROM expected_principal OR
     requested_durable_intent_sha256 !~ '^[0-9a-f]{64}$' OR
     requested_durable_intent_sha256 = repeat('0', 64) OR
     requested_intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_effect_id !~ '^[0-9a-f]{64}$' OR
     requested_effect_id = repeat('0', 64) OR
     requested_witness_namespace !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_operation NOT IN ('prepare', 'finalize') OR
     requested_idempotency_key !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_mutation_request_sha256 !~ '^[0-9a-f]{64}$' OR
     requested_mutation_request_sha256 = repeat('0', 64) OR
     requested_endpoint_manifest_sha256 !~ '^[0-9a-f]{64}$' OR
     requested_endpoint_manifest_sha256 = repeat('0', 64) OR
     requested_policy_revision NOT BETWEEN 1 AND 9223372036854775807 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid dispatch selector';
  END IF;

  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id,
    requested_effect_id,
    expected_principal,
    requested_idempotency_key
  );
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_authority_rows_v2(
    expected_principal, requested_effect_id, requested_endpoint_manifest_sha256
  );

  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE policy_roots.principal_id = expected_principal;
  IF NOT FOUND OR NOT root.active OR
     root.state_namespace IS DISTINCT FROM requested_witness_namespace OR
     root.allowed_operation IS DISTINCT FROM requested_operation OR
     root.current_policy_revision IS DISTINCT FROM requested_policy_revision OR
     root.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current policy root unavailable';
  END IF;

  SELECT * INTO effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations
  WHERE effect_authorizations.effect_id = requested_effect_id;
  IF NOT FOUND OR NOT effect.active OR
     effect.intent_id IS DISTINCT FROM requested_intent_id OR
     effect.principal_id IS DISTINCT FROM expected_principal OR
     effect.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     effect.state_namespace IS DISTINCT FROM requested_witness_namespace OR
     effect.operation IS DISTINCT FROM requested_operation OR
     effect.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     effect.policy_revision IS DISTINCT FROM requested_policy_revision OR
     effect.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     effect.mutation_request_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._mutation_request_sha256_v2(
         effect.operation, effect.canonical_request_raw
       ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'active effect authorization unavailable';
  END IF;

  SELECT * INTO manifest
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  WHERE endpoint_manifests.manifest_sha256 = requested_endpoint_manifest_sha256;
  IF NOT FOUND OR
     manifest.manifest_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(manifest.manifest_raw) OR
     manifest.client_principal_id IS DISTINCT FROM expected_principal OR
     manifest.witness_namespace IS DISTINCT FROM requested_witness_namespace OR
     manifest.witness_policy_sha256 IS DISTINCT FROM root.current_witness_policy_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'endpoint manifest invariant failed';
  END IF;

  SELECT * INTO ca_generation
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
  WHERE server_ca_generations.server_ca_generation = manifest.server_ca_generation AND
        server_ca_generations.server_ca_bundle_sha256 = manifest.server_ca_bundle_sha256;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'CA generation unavailable';
  END IF;

  SELECT * INTO ca_material
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
  WHERE server_ca_materials.server_ca_generation = manifest.server_ca_generation AND
        server_ca_materials.server_ca_bundle_sha256 = manifest.server_ca_bundle_sha256
  FOR SHARE;
  IF NOT FOUND OR ca_material.server_ca_bundle_sha256 IS DISTINCT FROM
      w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
        ca_material.canonical_server_ca_bundle_raw
      ) OR octet_length(ca_material.canonical_server_ca_bundle_raw) NOT BETWEEN 2 AND 262144 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'canonical CA material unavailable';
  END IF;

  SELECT * INTO current_mapping
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  WHERE current_client_spki_mappings.principal_id = expected_principal
  FOR SHARE;
  IF NOT FOUND OR NOT current_mapping.active OR
     current_mapping.mapping_generation IS DISTINCT FROM manifest.client_spki_mapping_generation OR
     current_mapping.client_certificate_spki_sha256 IS DISTINCT FROM
       manifest.client_certificate_spki_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current client mapping unavailable';
  END IF;

  SELECT * INTO credential
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
  WHERE client_credential_generations.principal_id = current_mapping.principal_id AND
        client_credential_generations.mapping_generation = current_mapping.mapping_generation AND
        client_credential_generations.client_certificate_spki_sha256 =
          current_mapping.client_certificate_spki_sha256
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'client credential generation unavailable';
  END IF;
  IF NOT w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(
    credential.client_certificate_chain_der
  ) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid certificate chain size';
  END IF;
  FOREACH certificate_der IN ARRAY credential.client_certificate_chain_der LOOP
    IF octet_length(certificate_der) NOT BETWEEN 1 AND 262144 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'invalid certificate DER size';
    END IF;
    certificate_bytes := certificate_bytes + octet_length(certificate_der);
    IF certificate_bytes > 262144 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2002', MESSAGE = 'certificate chain too large';
    END IF;
  END LOOP;

  -- These three queries deliberately exercise all unique association paths.
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_dispatch_durable_rows_v2(
    requested_intent_id, requested_effect_id, expected_principal, requested_idempotency_key
  );
  SELECT * INTO by_intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.intent_id = requested_intent_id;
  SELECT * INTO by_effect
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.effect_id = requested_effect_id;
  SELECT * INTO by_request
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE durable_intents.principal_id = expected_principal AND
        durable_intents.idempotency_key = requested_idempotency_key;
  IF by_intent.intent_id IS NULL OR by_effect.intent_id IS NULL OR by_request.intent_id IS NULL OR
     by_intent.intent_id IS DISTINCT FROM by_effect.intent_id OR
     by_intent.intent_id IS DISTINCT FROM by_request.intent_id THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'durable association conflict';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_intent);
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_effect);
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_durable_row_v2(by_request);
  IF by_intent.intent_id IS DISTINCT FROM requested_intent_id OR
     by_intent.effect_id IS DISTINCT FROM requested_effect_id OR
     by_intent.principal_id IS DISTINCT FROM expected_principal OR
     by_intent.state_namespace IS DISTINCT FROM requested_witness_namespace OR
     by_intent.operation IS DISTINCT FROM requested_operation OR
     by_intent.idempotency_key IS DISTINCT FROM requested_idempotency_key OR
     by_intent.mutation_request_sha256 IS DISTINCT FROM requested_mutation_request_sha256 OR
     by_intent.canonical_request_raw IS DISTINCT FROM effect.canonical_request_raw OR
     by_intent.endpoint_manifest_sha256 IS DISTINCT FROM requested_endpoint_manifest_sha256 OR
     by_intent.policy_revision IS DISTINCT FROM requested_policy_revision OR
     by_intent.phase IS DISTINCT FROM 'RESOLVE_ONLY' OR
     by_intent.canonical_intent_sha256 IS DISTINCT FROM requested_durable_intent_sha256 OR
     octet_length(by_intent.canonical_intent_raw) NOT BETWEEN 2 AND 393216 OR
     octet_length(by_intent.canonical_request_raw) NOT BETWEEN 2 AND 262144 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2001', MESSAGE = 'exact durable intent conflict';
  END IF;

  RETURN QUERY SELECT
    by_intent.canonical_intent_sha256::text,
    by_intent.intent_id::text,
    by_intent.effect_id::text,
    by_intent.principal_id::text,
    by_intent.state_namespace::text,
    by_intent.operation,
    by_intent.idempotency_key::text,
    by_intent.mutation_request_sha256::text,
    by_intent.endpoint_manifest_sha256::text,
    by_intent.policy_revision,
    by_intent.canonical_intent_raw,
    by_intent.canonical_request_raw,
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
    manifest.manifest_sha256::text,
    ca_material.canonical_server_ca_bundle_raw,
    credential.credential_locator::text,
    current_mapping.principal_id::text,
    current_mapping.mapping_generation,
    current_mapping.client_certificate_spki_sha256::text,
    credential.client_certificate_chain_der;
END
$fn$;

INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings(
  database_role, principal_id, runtime_mode
) VALUES
  ('w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a', 'principal.candidate', 'DISPATCHER'),
  ('w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b', 'principal.other', 'DISPATCHER');

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2.begin_current_endpoint_dispatch_v2(
    text, text, text, text, text, text, text, text, text, text, text, bigint
  ) TO
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_a,
  w2cpay_fa_witness_dispatch_pg_v2_dispatcher_b;

RESET ROLE;
RESET search_path;
