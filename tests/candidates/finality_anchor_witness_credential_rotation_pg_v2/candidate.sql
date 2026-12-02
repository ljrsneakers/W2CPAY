\set ON_ERROR_STOP on

-- ISOLATED, NON-PRODUCTION ADD-ON CANDIDATE ONLY.
-- Load intent-pg-v2, dispatch-pg-v2, and dispatch-fence-pg-v2 first.
-- This file proves a least-authority, root-first credential rotation shape; it
-- is not a production migration and grants no Workflow/payment authority.

DO $precondition$
BEGIN
  IF to_regnamespace('w2cpay_finality_anchor_witness_intent_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_dispatch_pg_v2') IS NULL OR
     to_regnamespace('w2cpay_finality_anchor_witness_dispatch_fence_pg_v2') IS NULL THEN
    RAISE EXCEPTION 'intent, dispatch, and dispatch-fence PG v2 candidates must be loaded first';
  END IF;
END
$precondition$;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_pg_v2_owner
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                 WHERE rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_rotator') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_pg_v2_rotator
      LOGIN PASSWORD 'candidate-credential-rotator-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_witness_credential_rotation_pg_v2_security_approver') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_pg_v2_security_approver LOGIN PASSWORD 'candidate-security-approver-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver LOGIN PASSWORD 'candidate-operations-approver-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_rotator
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_security_approver LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $membership$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_witness_credential_rotation_pg_v2_owner',
      'w2cpay_fa_witness_credential_rotation_pg_v2_rotator',
      'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
      'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_witness_credential_rotation_pg_v2_owner',
      'w2cpay_fa_witness_credential_rotation_pg_v2_rotator',
      'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
      'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver'
    )
  ) THEN
    RAISE EXCEPTION 'credential rotation roles must have no role membership';
  END IF;
END
$membership$;

DO $database_acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I', current_database(),
    'w2cpay_fa_witness_credential_rotation_pg_v2_rotator');
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I', current_database(), 'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver');
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I', current_database(), 'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver');
END
$database_acl$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_credential_rotation_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_credential_rotation_pg_v2
  AUTHORIZATION w2cpay_fa_witness_credential_rotation_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_credential_rotation_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_credential_rotation_pg_v2
  TO w2cpay_fa_witness_credential_rotation_pg_v2_rotator,
     w2cpay_fa_witness_credential_rotation_pg_v2_security_approver,
     w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;

-- Intent-owner half. It takes the shared policy root first, verifies the new
-- immutable manifest document against every scalar, rejects any ARMED fence,
-- inserts the new manifest, and advances the root exactly once. Old manifests
-- remain immutable and addressable for historical Resolve.
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._rotate_endpoint_manifest_v2(
  expected_principal text,
  expected_policy_revision bigint,
  expected_old_manifest_sha256 text,
  requested_new_manifest_sha256 text,
  requested_new_manifest_raw bytea,
  requested_https_authority text,
  requested_server_name text,
  requested_server_spki_sha256 text,
  requested_server_ca_bundle_sha256 text,
  requested_server_ca_generation bigint,
  requested_client_certificate_spki_sha256 text,
  requested_client_mapping_generation bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE old_manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
DECLARE document jsonb;
BEGIN
  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE policy_roots.principal_id = expected_principal
  FOR UPDATE;
  IF root.principal_id IS NULL OR NOT root.active OR
     root.current_policy_revision IS DISTINCT FROM expected_policy_revision OR
     root.endpoint_manifest_sha256 IS DISTINCT FROM expected_old_manifest_sha256 OR
     root.current_policy_revision >= 9223372036854775807 OR
     requested_client_mapping_generation >= 9223372036854775807 OR
     requested_new_manifest_sha256 !~ '^[0-9a-f]{64}$' OR
     requested_new_manifest_sha256 = repeat('0', 64) OR
     requested_new_manifest_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_new_manifest_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301', MESSAGE = 'credential rotation root conflict';
  END IF;

  SELECT * INTO old_manifest
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  WHERE endpoint_manifests.manifest_sha256 = root.endpoint_manifest_sha256
  FOR SHARE;
  IF old_manifest.manifest_sha256 IS NULL OR
     requested_client_mapping_generation <= old_manifest.client_spki_mapping_generation OR
     requested_https_authority IS DISTINCT FROM old_manifest.https_authority OR
     requested_server_name IS DISTINCT FROM old_manifest.server_name OR
     requested_server_spki_sha256 IS DISTINCT FROM old_manifest.server_spki_sha256 OR
     requested_server_ca_bundle_sha256 IS DISTINCT FROM old_manifest.server_ca_bundle_sha256 OR
     requested_server_ca_generation IS DISTINCT FROM old_manifest.server_ca_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301', MESSAGE = 'credential rotation manifest conflict';
  END IF;

  PERFORM 1
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
  WHERE server_ca_generations.server_ca_generation = requested_server_ca_generation AND
        server_ca_generations.server_ca_bundle_sha256 = requested_server_ca_bundle_sha256
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'credential rotation CA unavailable';
  END IF;

  PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(
    expected_principal
  );

  BEGIN
    document := convert_from(requested_new_manifest_raw, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'credential rotation manifest is invalid';
  END;
  IF jsonb_typeof(document) IS DISTINCT FROM 'object' OR
     (SELECT count(*) FROM jsonb_object_keys(document)) <> 15 OR
     document ->> 'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-witness-endpoint-manifest.v2' OR
     document ->> 'https_authority' IS DISTINCT FROM requested_https_authority OR
     document ->> 'server_name' IS DISTINCT FROM requested_server_name OR
     document ->> 'alpn' IS DISTINCT FROM 'http/1.1' OR
     document ->> 'server_spki_sha256' IS DISTINCT FROM requested_server_spki_sha256 OR
     document ->> 'server_ca_bundle_sha256' IS DISTINCT FROM requested_server_ca_bundle_sha256 OR
     (document ->> 'server_ca_generation')::bigint IS DISTINCT FROM requested_server_ca_generation OR
     document ->> 'client_principal_id' IS DISTINCT FROM expected_principal OR
     document ->> 'client_certificate_spki_sha256' IS DISTINCT FROM requested_client_certificate_spki_sha256 OR
     (document ->> 'client_spki_mapping_generation')::bigint IS DISTINCT FROM requested_client_mapping_generation OR
     document ->> 'witness_namespace' IS DISTINCT FROM root.state_namespace OR
     document ->> 'witness_policy_sha256' IS DISTINCT FROM root.current_witness_policy_sha256 OR
     document ->> 'prepare_path' IS DISTINCT FROM '/v2/prepare' OR
     document ->> 'finalize_path' IS DISTINCT FROM '/v2/finalize' OR
     document ->> 'resolve_path' IS DISTINCT FROM '/v2/idempotency-results/resolve' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'credential rotation manifest binding mismatch';
  END IF;

  INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(
    manifest_sha256, manifest_raw, https_authority, server_name, alpn,
    server_spki_sha256, server_ca_bundle_sha256, server_ca_generation,
    client_principal_id, client_certificate_spki_sha256, client_spki_mapping_generation,
    witness_namespace, witness_policy_sha256, prepare_path, finalize_path, resolve_path
  ) VALUES (
    requested_new_manifest_sha256, requested_new_manifest_raw,
    requested_https_authority, requested_server_name, 'http/1.1',
    requested_server_spki_sha256, requested_server_ca_bundle_sha256,
    requested_server_ca_generation, expected_principal,
    requested_client_certificate_spki_sha256, requested_client_mapping_generation,
    root.state_namespace, root.current_witness_policy_sha256,
    '/v2/prepare', '/v2/finalize', '/v2/idempotency-results/resolve'
  );

  UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  SET current_policy_revision = root.current_policy_revision + 1,
      endpoint_manifest_sha256 = requested_new_manifest_sha256
  WHERE principal_id = expected_principal;
  RETURN true;
END
$fn$;
CREATE FUNCTION w2cpay_finality_anchor_witness_intent_pg_v2._assert_rotated_endpoint_v2(
  expected_principal text,
  expected_policy_revision bigint,
  expected_manifest_sha256 text,
  expected_mapping_generation bigint,
  expected_client_spki_sha256 text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE manifest w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests%ROWTYPE;
BEGIN
  SELECT * INTO root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE policy_roots.principal_id = expected_principal FOR SHARE;
  SELECT * INTO manifest
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
  WHERE endpoint_manifests.manifest_sha256 = root.endpoint_manifest_sha256 FOR SHARE;
  IF root.principal_id IS NULL OR manifest.manifest_sha256 IS NULL OR
     root.current_policy_revision IS DISTINCT FROM expected_policy_revision OR
     root.endpoint_manifest_sha256 IS DISTINCT FROM expected_manifest_sha256 OR
     manifest.client_principal_id IS DISTINCT FROM expected_principal OR
     manifest.client_spki_mapping_generation IS DISTINCT FROM expected_mapping_generation OR
     manifest.client_certificate_spki_sha256 IS DISTINCT FROM expected_client_spki_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'rotated endpoint verification failed';
  END IF;
  RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._rotate_endpoint_manifest_v2(
    text,bigint,text,text,bytea,text,text,text,text,bigint,text,bigint
  ) FROM PUBLIC;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._assert_rotated_endpoint_v2(
    text,bigint,text,bigint,text
  ) FROM PUBLIC;
RESET ROLE;

-- Dispatch-owner half. Direct mapping UPDATE remains trigger-denied. Only this
-- helper may insert a never-reused generation and switch the current pointer,
-- after the same transaction has already advanced the protected root.
SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
BEGIN
  IF current_setting('w2cpay.witness_credential_rotation_pg_v2', true) IS DISTINCT FROM 'on' OR
     NEW.principal_id IS DISTINCT FROM OLD.principal_id OR OLD.active IS NOT TRUE OR NEW.active IS NOT TRUE OR
     NEW.mapping_generation <= OLD.mapping_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'direct client mapping change is forbidden';
  END IF;
  RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()
  FROM PUBLIC;
DROP TRIGGER immutable_current_client_spki_mappings
  ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings;
CREATE TRIGGER protected_current_client_spki_mappings
  BEFORE UPDATE OR DELETE
  ON w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  FOR EACH ROW EXECUTE FUNCTION
    w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_dispatch_pg_v2._rotate_client_mapping_v2(
  expected_principal text,
  expected_old_mapping_generation bigint,
  expected_old_client_spki_sha256 text,
  requested_new_mapping_generation bigint,
  requested_new_client_spki_sha256 text,
  requested_client_certificate_chain_der bytea[],
  requested_credential_locator text,
  expected_new_manifest_sha256 text,
  expected_new_policy_revision bigint
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
DECLARE mapping w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._assert_rotated_endpoint_v2(
    expected_principal, expected_new_policy_revision, expected_new_manifest_sha256,
    requested_new_mapping_generation, requested_new_client_spki_sha256
  );
  SELECT * INTO mapping
  FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  WHERE current_client_spki_mappings.principal_id = expected_principal
  FOR UPDATE;
  IF mapping.principal_id IS NULL OR NOT mapping.active OR
     mapping.mapping_generation IS DISTINCT FROM expected_old_mapping_generation OR
     mapping.client_certificate_spki_sha256 IS DISTINCT FROM expected_old_client_spki_sha256 OR
     requested_new_mapping_generation <= mapping.mapping_generation THEN
    RAISE EXCEPTION USING ERRCODE = 'P2301', MESSAGE = 'credential mapping conflict';
  END IF;
  INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(
    principal_id, mapping_generation, client_certificate_spki_sha256,
    client_certificate_chain_der, credential_locator
  ) VALUES (
    expected_principal, requested_new_mapping_generation,
    requested_new_client_spki_sha256, requested_client_certificate_chain_der,
    requested_credential_locator
  );
  PERFORM set_config('w2cpay.witness_credential_rotation_pg_v2', 'on', true);
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
  SET mapping_generation = requested_new_mapping_generation,
      client_certificate_spki_sha256 = requested_new_client_spki_sha256
  WHERE principal_id = expected_principal;
  PERFORM set_config('w2cpay.witness_credential_rotation_pg_v2', 'off', true);
  RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._rotate_client_mapping_v2(
    text,bigint,text,bigint,text,bytea[],text,text,bigint
  ) FROM PUBLIC;
RESET ROLE;

-- The only callable rotation entry. Nested SECURITY DEFINER helpers retain
-- table ownership boundaries while sharing this transaction atomically.
SET ROLE w2cpay_fa_witness_credential_rotation_pg_v2_owner;
CREATE TABLE w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2(
  command_sha256 text PRIMARY KEY CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
  command_id text UNIQUE NOT NULL CHECK(command_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  actor_id text NOT NULL CHECK(actor_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  command_raw bytea UNIQUE NOT NULL CHECK(octet_length(command_raw) BETWEEN 2 AND 1048576),
  security_key_id text NOT NULL CHECK(security_key_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  security_signature bytea NOT NULL CHECK(octet_length(security_signature)=64),
  operations_key_id text NOT NULL CHECK(operations_key_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  operations_signature bytea NOT NULL CHECK(octet_length(operations_signature)=64),
  principal_id text NOT NULL,
  new_policy_revision bigint NOT NULL,
  new_manifest_sha256 text NOT NULL,
  new_mapping_generation bigint NOT NULL,
  new_client_spki_sha256 text NOT NULL,
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK(security_key_id<>operations_key_id)
);
CREATE TABLE w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2(
  command_sha256 text NOT NULL CHECK(command_sha256 ~ '^[0-9a-f]{64}$'),
  approval_role text NOT NULL CHECK(approval_role IN ('SECURITY','OPERATIONS')),
  command_id text NOT NULL CHECK(command_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  actor_id text NOT NULL CHECK(actor_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  command_raw bytea NOT NULL CHECK(octet_length(command_raw) BETWEEN 2 AND 1048576),
  key_id text NOT NULL CHECK(key_id ~ '^[a-z0-9][a-z0-9._:-]{2,127}$'),
  signature bytea NOT NULL CHECK(octet_length(signature)=64),
  attested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(command_sha256,approval_role), UNIQUE(command_id,approval_role)
);

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._deny_approved_rotation_audit_change_v2()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='approved rotation audit is immutable';
END
$fn$;
CREATE TRIGGER immutable_approved_rotation_audit_v2
BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2
FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._deny_approved_rotation_audit_change_v2();
CREATE TRIGGER immutable_rotation_approval_attestations_v2
BEFORE UPDATE OR DELETE ON w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
FOR EACH ROW EXECUTE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._deny_approved_rotation_audit_change_v2();

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(
  expected_role name,allowed_entry regprocedure,allowed_resolver regprocedure
) RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
  IF session_user<>expected_role OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role WHERE role.rolname=expected_role AND role.rolcanlogin AND
         NOT role.rolsuper AND NOT role.rolcreatedb AND NOT role.rolcreaterole AND
         NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role
       WHERE role.rolname='w2cpay_fa_witness_credential_rotation_pg_v2_owner' AND NOT role.rolcanlogin AND
         NOT role.rolsuper AND NOT role.rolcreatedb AND NOT role.rolcreaterole AND
         NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR pg_catalog.has_database_privilege(expected_role,current_database(),'TEMP') OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
       JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
       WHERE member_role.rolname IN (expected_role,'w2cpay_fa_witness_credential_rotation_pg_v2_owner') OR
         granted_role.rolname IN (expected_role,'w2cpay_fa_witness_credential_rotation_pg_v2_owner')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_namespace namespace
       WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
         namespace.nspname<>'w2cpay_finality_anchor_witness_credential_rotation_pg_v2' AND
         pg_catalog.has_schema_privilege(expected_role,namespace.oid,'USAGE')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc procedure
       JOIN pg_catalog.pg_namespace namespace ON namespace.oid=procedure.pronamespace
       WHERE namespace.nspname='w2cpay_finality_anchor_witness_credential_rotation_pg_v2' AND
          procedure.oid NOT IN (allowed_entry::oid,allowed_resolver::oid) AND
          pg_catalog.has_function_privilege(expected_role,procedure.oid,'EXECUTE')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='rotation approval service ACL drift';
  END IF;
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(name,regprocedure,regprocedure) FROM PUBLIC;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._lock_rotation_approval_v2(
  requested_role text,requested_command_sha256 text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
  IF requested_role NOT IN ('SECURITY','OPERATIONS') OR requested_command_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='rotation approval lock key invalid';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    'W2CPAY_ROTATION_APPROVAL_V2|'||length(requested_role)::text||':'||requested_role||
    '|'||length(requested_command_sha256)::text||':'||requested_command_sha256,887362947));
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._lock_rotation_approval_v2(text,text) FROM PUBLIC;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._register_rotation_approval_v2(
  requested_role text,requested_command_sha256 text,requested_command_id text,requested_actor_id text,
  requested_command_raw bytea,requested_key_id text,requested_signature bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE stored w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
BEGIN
  IF current_setting('synchronous_commit')<>'on' OR
     current_setting('statement_timeout')<>'8s' OR current_setting('lock_timeout')<>'4s' THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='rotation approval transaction settings invalid';
  END IF;
  IF requested_role NOT IN ('SECURITY','OPERATIONS') OR octet_length(requested_signature)<>64 OR
     requested_command_sha256 IS DISTINCT FROM w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
       convert_to('W2CPAY_WITNESS_CREDENTIAL_ROTATION_COMMAND_V2','UTF8')||decode('00','hex')||requested_command_raw) THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='rotation approval attestation invalid';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._lock_rotation_approval_v2(
    requested_role,requested_command_sha256);
  SELECT * INTO stored FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
  WHERE command_sha256=requested_command_sha256 AND approval_role=requested_role FOR SHARE;
  IF stored.command_sha256 IS NOT NULL THEN
    IF stored.command_id IS DISTINCT FROM requested_command_id OR stored.actor_id IS DISTINCT FROM requested_actor_id OR stored.command_raw IS DISTINCT FROM requested_command_raw OR stored.key_id IS DISTINCT FROM requested_key_id OR stored.signature IS DISTINCT FROM requested_signature THEN
      RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='rotation approval attestation conflict';
    END IF;
    RETURN true;
  END IF;
  INSERT INTO w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2(command_sha256,approval_role,command_id,actor_id,command_raw,key_id,signature)
  VALUES(requested_command_sha256,requested_role,requested_command_id,requested_actor_id,requested_command_raw,requested_key_id,requested_signature);
  RETURN true;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._resolve_rotation_approval_v2(
  requested_role text,requested_command_sha256 text,requested_command_id text,requested_actor_id text,
  requested_command_raw bytea,requested_key_id text,requested_signature bytea
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE stored w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
BEGIN
  IF current_setting('synchronous_commit')<>'on' OR
     current_setting('statement_timeout')<>'8s' OR current_setting('lock_timeout')<>'4s' THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='rotation approval resolution settings invalid';
  END IF;
  IF requested_role NOT IN ('SECURITY','OPERATIONS') OR octet_length(requested_signature)<>64 OR
     requested_command_sha256 IS DISTINCT FROM w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
       convert_to('W2CPAY_WITNESS_CREDENTIAL_ROTATION_COMMAND_V2','UTF8')||decode('00','hex')||requested_command_raw) THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='rotation approval resolution invalid';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._lock_rotation_approval_v2(
    requested_role,requested_command_sha256);
  SELECT * INTO stored FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
  WHERE command_sha256=requested_command_sha256 AND approval_role=requested_role FOR SHARE;
  IF stored.command_sha256 IS NULL THEN
    RETURN 'MISSING';
  END IF;
  IF stored.command_id IS DISTINCT FROM requested_command_id OR stored.actor_id IS DISTINCT FROM requested_actor_id OR
     stored.command_raw IS DISTINCT FROM requested_command_raw OR stored.key_id IS DISTINCT FROM requested_key_id OR
     stored.signature IS DISTINCT FROM requested_signature THEN
    RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='rotation approval resolution conflict';
  END IF;
  RETURN 'EXACT';
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._resolve_rotation_approval_v2(text,text,text,text,bytea,text,bytea) FROM PUBLIC;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(
   'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure,
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure);
 RETURN w2cpay_finality_anchor_witness_credential_rotation_pg_v2._register_rotation_approval_v2('SECURITY',$1,$2,$3,$4,$5,$6);
END $fn$;
CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(text,text,text,bytea,text,bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(
   'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver',
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure,
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure);
 RETURN w2cpay_finality_anchor_witness_credential_rotation_pg_v2._register_rotation_approval_v2('OPERATIONS',$1,$2,$3,$4,$5,$6);
END $fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(text,text,text,bytea,text,bytea)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(
   'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure,
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure);
 RETURN w2cpay_finality_anchor_witness_credential_rotation_pg_v2._resolve_rotation_approval_v2('SECURITY',$1,$2,$3,$4,$5,$6);
END $fn$;
CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(text,text,text,bytea,text,bytea)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._assert_approval_service_acl_v2(
   'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver',
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure,
   'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure);
 RETURN w2cpay_finality_anchor_witness_credential_rotation_pg_v2._resolve_rotation_approval_v2('OPERATIONS',$1,$2,$3,$4,$5,$6);
END $fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(
  expected_principal text,
  expected_policy_revision bigint,
  expected_old_manifest_sha256 text,
  expected_old_mapping_generation bigint,
  expected_old_client_spki_sha256 text,
  requested_new_manifest_sha256 text,
  requested_new_manifest_raw bytea,
  requested_https_authority text,
  requested_server_name text,
  requested_server_spki_sha256 text,
  requested_server_ca_bundle_sha256 text,
  requested_server_ca_generation bigint,
  requested_new_mapping_generation bigint,
  requested_new_client_spki_sha256 text,
  requested_client_certificate_chain_der bytea[],
  requested_credential_locator text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
BEGIN
  IF session_user IS DISTINCT FROM 'w2cpay_fa_witness_credential_rotation_pg_v2_rotator' OR
     current_setting('transaction_isolation') IS DISTINCT FROM 'read committed' OR
     current_setting('transaction_read_only') IS DISTINCT FROM 'off' OR
     current_setting('synchronous_commit') IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2302', MESSAGE = 'credential rotation runtime rejected';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._rotate_endpoint_manifest_v2(
    expected_principal, expected_policy_revision, expected_old_manifest_sha256,
    requested_new_manifest_sha256, requested_new_manifest_raw,
    requested_https_authority, requested_server_name, requested_server_spki_sha256,
    requested_server_ca_bundle_sha256, requested_server_ca_generation,
    requested_new_client_spki_sha256, requested_new_mapping_generation
  );
  PERFORM w2cpay_finality_anchor_witness_dispatch_pg_v2._rotate_client_mapping_v2(
    expected_principal, expected_old_mapping_generation, expected_old_client_spki_sha256,
    requested_new_mapping_generation, requested_new_client_spki_sha256,
    requested_client_certificate_chain_der, requested_credential_locator,
    requested_new_manifest_sha256, expected_policy_revision + 1
  );
  RETURN true;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
  expected_principal text, expected_policy_revision bigint,
  expected_old_manifest_sha256 text, expected_old_mapping_generation bigint,
  expected_old_client_spki_sha256 text, requested_new_manifest_sha256 text,
  requested_new_manifest_raw bytea, requested_https_authority text,
  requested_server_name text, requested_server_spki_sha256 text,
  requested_server_ca_bundle_sha256 text, requested_server_ca_generation bigint,
  requested_new_mapping_generation bigint, requested_new_client_spki_sha256 text,
  requested_client_certificate_chain_der bytea[], requested_credential_locator text,
  requested_command_id text, requested_actor_id text, requested_command_sha256 text,
  requested_command_raw bytea, requested_security_key_id text,
  requested_security_signature bytea, requested_operations_key_id text,
  requested_operations_signature bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE stored w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2%ROWTYPE;
DECLARE security_attestation w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
DECLARE operations_attestation w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
DECLARE command_document jsonb;
DECLARE rotation_document jsonb;
DECLARE manifest_document jsonb;
DECLARE chain_document jsonb;
DECLARE chain_index integer;
BEGIN
  IF session_user IS DISTINCT FROM 'w2cpay_fa_witness_credential_rotation_pg_v2_rotator' OR
     NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role
       WHERE role.rolname=session_user AND role.rolcanlogin AND NOT role.rolsuper AND
         NOT role.rolcreatedb AND NOT role.rolcreaterole AND NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles role
       WHERE role.rolname='w2cpay_fa_witness_credential_rotation_pg_v2_owner' AND NOT role.rolcanlogin AND
         NOT role.rolsuper AND NOT role.rolcreatedb AND NOT role.rolcreaterole AND
         NOT role.rolreplication AND NOT role.rolbypassrls
     ) OR pg_catalog.has_database_privilege(session_user,current_database(),'TEMP') OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
       JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
       WHERE member_role.rolname IN (session_user,'w2cpay_fa_witness_credential_rotation_pg_v2_owner') OR
         granted_role.rolname IN (session_user,'w2cpay_fa_witness_credential_rotation_pg_v2_owner')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_namespace namespace
       WHERE namespace.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
         namespace.nspname<>'w2cpay_finality_anchor_witness_credential_rotation_pg_v2' AND
         pg_catalog.has_schema_privilege(session_user,namespace.oid,'USAGE')
     ) OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc procedure
       JOIN pg_catalog.pg_namespace namespace ON namespace.oid=procedure.pronamespace
       WHERE namespace.nspname='w2cpay_finality_anchor_witness_credential_rotation_pg_v2' AND
         procedure.oid<>'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea)'::regprocedure AND
         pg_catalog.has_function_privilege(session_user,procedure.oid,'EXECUTE')
     ) OR
     requested_command_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_actor_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_security_key_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_operations_key_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     requested_security_key_id=requested_operations_key_id OR
     octet_length(requested_security_signature)<>64 OR
     octet_length(requested_operations_signature)<>64 OR
     octet_length(requested_command_raw) NOT BETWEEN 2 AND 1048576 OR
     requested_command_sha256 IS DISTINCT FROM w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
       convert_to('W2CPAY_WITNESS_CREDENTIAL_ROTATION_COMMAND_V2','UTF8')||decode('00','hex')||requested_command_raw
     ) THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='approved rotation evidence invalid';
  END IF;
  BEGIN
    command_document:=convert_from(requested_command_raw,'UTF8')::jsonb;
    rotation_document:=command_document->'rotation';
    manifest_document:=convert_from(requested_new_manifest_raw,'UTF8')::jsonb;
    chain_document:=rotation_document->'ClientCertificateChainDER';
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='approved rotation command invalid';
  END;
  IF command_document->>'schema' IS DISTINCT FROM 'w2cpay.finality-anchor-witness-credential-rotation-command.v2' OR
     command_document->>'command_id' IS DISTINCT FROM requested_command_id OR
     command_document->>'actor_id' IS DISTINCT FROM requested_actor_id OR
     (rotation_document->>'ExpectedPolicyRevision')::bigint IS DISTINCT FROM expected_policy_revision OR
     rotation_document->>'ExpectedOldManifestSHA256' IS DISTINCT FROM expected_old_manifest_sha256 OR
     (rotation_document->>'ExpectedOldMappingGeneration')::bigint IS DISTINCT FROM expected_old_mapping_generation OR
     rotation_document->>'ExpectedOldClientSPKISHA256' IS DISTINCT FROM expected_old_client_spki_sha256 OR
     rotation_document->>'CredentialLocator' IS DISTINCT FROM requested_credential_locator OR
     rotation_document->'NewManifestFields'->>'HTTPSAuthority' IS DISTINCT FROM requested_https_authority OR
     rotation_document->'NewManifestFields'->>'ServerName' IS DISTINCT FROM requested_server_name OR
     rotation_document->'NewManifestFields'->>'ServerSPKISHA256' IS DISTINCT FROM requested_server_spki_sha256 OR
     rotation_document->'NewManifestFields'->>'ServerCABundleSHA256' IS DISTINCT FROM requested_server_ca_bundle_sha256 OR
     (rotation_document->'NewManifestFields'->>'ServerCAGeneration')::bigint IS DISTINCT FROM requested_server_ca_generation OR
     rotation_document->'NewManifestFields'->>'ClientPrincipalID' IS DISTINCT FROM expected_principal OR
     rotation_document->'NewManifestFields'->>'ClientCertificateSPKISHA256' IS DISTINCT FROM requested_new_client_spki_sha256 OR
     (rotation_document->'NewManifestFields'->>'ClientSPKIMappingGeneration')::bigint IS DISTINCT FROM requested_new_mapping_generation OR
     rotation_document->'NewManifestFields'->>'WitnessNamespace' IS DISTINCT FROM manifest_document->>'witness_namespace' OR
     rotation_document->'NewManifestFields'->>'WitnessPolicySHA256' IS DISTINCT FROM manifest_document->>'witness_policy_sha256' OR
     rotation_document->'NewManifestFields'->>'PreparePath' IS DISTINCT FROM manifest_document->>'prepare_path' OR
     rotation_document->'NewManifestFields'->>'FinalizePath' IS DISTINCT FROM manifest_document->>'finalize_path' OR
     rotation_document->'NewManifestFields'->>'ResolvePath' IS DISTINCT FROM manifest_document->>'resolve_path' OR
     jsonb_typeof(chain_document) IS DISTINCT FROM 'array' OR
     jsonb_array_length(chain_document) IS DISTINCT FROM cardinality(requested_client_certificate_chain_der) THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='approved rotation command binding mismatch';
  END IF;
  FOR chain_index IN 0..jsonb_array_length(chain_document)-1 LOOP
    IF decode(chain_document->>chain_index,'base64') IS DISTINCT FROM requested_client_certificate_chain_der[chain_index+1] THEN
      RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='approved rotation certificate binding mismatch';
    END IF;
  END LOOP;

  SELECT * INTO security_attestation
  FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
  WHERE command_sha256=requested_command_sha256 AND approval_role='SECURITY' FOR SHARE;
  SELECT * INTO operations_attestation
  FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
  WHERE command_sha256=requested_command_sha256 AND approval_role='OPERATIONS' FOR SHARE;
  IF security_attestation.command_sha256 IS NULL OR operations_attestation.command_sha256 IS NULL OR
     security_attestation.command_id IS DISTINCT FROM requested_command_id OR
     security_attestation.actor_id IS DISTINCT FROM requested_actor_id OR
     security_attestation.command_raw IS DISTINCT FROM requested_command_raw OR
     security_attestation.key_id IS DISTINCT FROM requested_security_key_id OR
     security_attestation.signature IS DISTINCT FROM requested_security_signature OR
     operations_attestation.command_id IS DISTINCT FROM requested_command_id OR
     operations_attestation.actor_id IS DISTINCT FROM requested_actor_id OR
     operations_attestation.command_raw IS DISTINCT FROM requested_command_raw OR
     operations_attestation.key_id IS DISTINCT FROM requested_operations_key_id OR
     operations_attestation.signature IS DISTINCT FROM requested_operations_signature THEN
    RAISE EXCEPTION USING ERRCODE='P2302',MESSAGE='independent rotation approvals missing or mismatched';
  END IF;

  SELECT * INTO stored FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2
  WHERE command_sha256=requested_command_sha256 FOR SHARE;
  IF stored.command_sha256 IS NOT NULL THEN
    IF stored.command_id IS DISTINCT FROM requested_command_id OR stored.actor_id IS DISTINCT FROM requested_actor_id OR
       stored.command_raw IS DISTINCT FROM requested_command_raw OR stored.security_key_id IS DISTINCT FROM requested_security_key_id OR
       stored.security_signature IS DISTINCT FROM requested_security_signature OR stored.operations_key_id IS DISTINCT FROM requested_operations_key_id OR
       stored.operations_signature IS DISTINCT FROM requested_operations_signature OR stored.principal_id IS DISTINCT FROM expected_principal OR
       stored.new_policy_revision IS DISTINCT FROM expected_policy_revision+1 OR stored.new_manifest_sha256 IS DISTINCT FROM requested_new_manifest_sha256 OR
       stored.new_mapping_generation IS DISTINCT FROM requested_new_mapping_generation OR stored.new_client_spki_sha256 IS DISTINCT FROM requested_new_client_spki_sha256 THEN
      RAISE EXCEPTION USING ERRCODE='P2301',MESSAGE='approved rotation audit conflict';
    END IF;
    RETURN true;
  END IF;

  PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(
    expected_principal,expected_policy_revision,expected_old_manifest_sha256,
    expected_old_mapping_generation,expected_old_client_spki_sha256,
    requested_new_manifest_sha256,requested_new_manifest_raw,requested_https_authority,
    requested_server_name,requested_server_spki_sha256,requested_server_ca_bundle_sha256,
    requested_server_ca_generation,requested_new_mapping_generation,
    requested_new_client_spki_sha256,requested_client_certificate_chain_der,
    requested_credential_locator
  );
  INSERT INTO w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2 VALUES(
    requested_command_sha256,requested_command_id,requested_actor_id,requested_command_raw,
    requested_security_key_id,requested_security_signature,requested_operations_key_id,
    requested_operations_signature,expected_principal,expected_policy_revision+1,
    requested_new_manifest_sha256,requested_new_mapping_generation,
    requested_new_client_spki_sha256,clock_timestamp()
  );
  RETURN true;
END
$fn$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2 FROM
  w2cpay_fa_witness_credential_rotation_pg_v2_rotator,
  w2cpay_fa_witness_credential_rotation_pg_v2_security_approver,
  w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
    text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,
    text,text,text,bytea,text,bytea,text,bytea
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_rotator;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(
    text,text,text,bytea,text,bytea
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_security_approver;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(
    text,text,text,bytea,text,bytea
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_security_approver;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(
    text,text,text,bytea,text,bytea
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(
    text,text,text,bytea,text,bytea
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;
RESET ROLE;

-- Cross-owner helpers are callable only by the no-login rotation owner.
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  TO w2cpay_fa_witness_credential_rotation_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._rotate_endpoint_manifest_v2(
    text,bigint,text,text,bytea,text,text,text,text,bigint,text,bigint
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(bytea)
  TO w2cpay_fa_witness_credential_rotation_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_intent_pg_v2._assert_rotated_endpoint_v2(
    text,bigint,text,bigint,text
  ) TO w2cpay_fa_witness_dispatch_pg_v2_owner;
RESET ROLE;
SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2
  TO w2cpay_fa_witness_credential_rotation_pg_v2_owner;
GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_dispatch_pg_v2._rotate_client_mapping_v2(
    text,bigint,text,bigint,text,bytea[],text,text,bigint
  ) TO w2cpay_fa_witness_credential_rotation_pg_v2_owner;
RESET ROLE;

REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_intent_pg_v2 FROM
  w2cpay_fa_witness_credential_rotation_pg_v2_owner,
  w2cpay_fa_witness_credential_rotation_pg_v2_rotator;
REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_pg_v2 FROM
  w2cpay_fa_witness_credential_rotation_pg_v2_owner,
  w2cpay_fa_witness_credential_rotation_pg_v2_rotator;
REVOKE ALL ON ALL TABLES IN SCHEMA
  w2cpay_finality_anchor_witness_dispatch_fence_pg_v2 FROM
  w2cpay_fa_witness_credential_rotation_pg_v2_owner,
  w2cpay_fa_witness_credential_rotation_pg_v2_rotator;

RESET search_path;
