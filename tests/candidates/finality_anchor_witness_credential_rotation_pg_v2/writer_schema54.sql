\set ON_ERROR_STOP on

-- Candidate-only overlay for an exact Schema54 database. Load all 54
-- historical migrations and the Witness credential-rotation candidate first.
-- This is intentionally not a production migration.

DO $precondition$
BEGIN
  IF (SELECT version FROM public.schema_migrations) <> 54 OR
     to_regnamespace('w2cpay_finality_anchor_witness_credential_rotation_pg_v2') IS NULL THEN
    RAISE EXCEPTION 'exact Schema54 and credential rotation candidate are required';
  END IF;
END
$precondition$;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime') THEN
    CREATE ROLE w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime
      LOGIN PASSWORD 'candidate-credential-writer-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;
ALTER ROLE w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $database_acl$
BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I',current_database(),
    'w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime');
END
$database_acl$;

DROP SCHEMA IF EXISTS w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2 CASCADE;
CREATE SCHEMA w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2
  AUTHORIZATION w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
REVOKE ALL ON SCHEMA w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2 FROM PUBLIC;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime;

SET ROLE w2cpay_table_owner;
INSERT INTO auth.admin_step_up_actions(
  action_code,resource_type,permission_code,scope_policy,http_method,route_template,
  collection_resource_id,status
) VALUES(
  'witness.credential.rotate','WITNESS_CREDENTIAL','setting.write','PLATFORM_ONLY','POST',
  '/api/admin/v1/platform/witness-credentials/actions/rotate',
  NULL,'ACTIVE'
);
ALTER TABLE auth.admin_step_up_grants DROP CONSTRAINT ck_admin_step_up_grants_registry;
ALTER TABLE auth.admin_step_up_grants ADD CONSTRAINT ck_admin_step_up_grants_registry CHECK(
  (action_code='invoice.resolve_no_valid_payment' AND resource_type='INVOICE') OR
  (action_code='merchant.create' AND resource_type='MERCHANT_COLLECTION') OR
  (action_code='merchant.activate' AND resource_type='MERCHANT') OR
  (action_code='api_key.create' AND resource_type='MERCHANT') OR
  (action_code='api_key.revoke' AND resource_type='API_KEY') OR
  (action_code='webhook.endpoint.create' AND resource_type='STORE') OR
  (action_code='webhook.endpoint.activate' AND resource_type='WEBHOOK_ENDPOINT') OR
  (action_code='webhook.endpoint.rotate_secret' AND resource_type='WEBHOOK_ENDPOINT') OR
  (action_code='webhook.endpoint.disable' AND resource_type='WEBHOOK_ENDPOINT') OR
  (action_code='webhook.endpoint.verify' AND resource_type='WEBHOOK_ENDPOINT') OR
  (action_code='witness.credential.rotate' AND resource_type='WITNESS_CREDENTIAL')
);
RESET ROLE;

SET ROLE w2cpay_fa_witness_credential_rotation_pg_v2_owner;
GRANT SELECT ON w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_credential_rotation_pg_v2
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
  text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,
  text,text,text,bytea,text,bytea,text,bytea
) TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(
  requested_command_sha256 text
) RETURNS TABLE(approval_role text,command_id text,actor_id text,command_raw bytea,key_id text,signature bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
  SELECT row.approval_role,row.command_id,row.actor_id,row.command_raw,row.key_id,row.signature
  FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 row
  WHERE row.command_sha256=requested_command_sha256
    AND row.approval_role IN ('SECURITY','OPERATIONS')
  ORDER BY row.approval_role
  FOR SHARE
$fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(text)
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;

-- The retained approved function originally admitted only the isolated
-- candidate rotator login. Replace exactly that one caller check so the new
-- authenticated writer login can traverse the existing audited primitive.
-- All other ACL, exact-approval and canonical-document checks remain intact.
DO $bind_writer_runtime$
DECLARE target regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea)'::regprocedure;
DECLARE definition text; DECLARE updated text; DECLARE needle text;
BEGIN
  definition:=pg_catalog.pg_get_functiondef(target);
  needle:='session_user IS DISTINCT FROM ''w2cpay_fa_witness_credential_rotation_pg_v2_rotator''';
  IF (length(definition)-length(replace(definition,needle,'')))/length(needle)<>1 THEN
    RAISE EXCEPTION 'approved rotation caller guard drift';
  END IF;
  updated:=replace(definition,needle,
    'session_user NOT IN (''w2cpay_fa_witness_credential_rotation_pg_v2_rotator'',''w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime'')');

  needle:='namespace.nspname<>''w2cpay_finality_anchor_witness_credential_rotation_pg_v2'' AND';
  IF (length(updated)-length(replace(updated,needle,'')))/length(needle)<>1 THEN
    RAISE EXCEPTION 'approved rotation schema allowlist guard drift';
  END IF;
  updated:=replace(updated,needle,
    'namespace.nspname NOT IN (''w2cpay_finality_anchor_witness_credential_rotation_pg_v2'',''w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2'') AND');
  EXECUTE updated;
END
$bind_writer_runtime$;

DO $bind_raw_rotation_runtime$
DECLARE target regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text)'::regprocedure;
DECLARE definition text; DECLARE needle text;
BEGIN
  definition:=pg_catalog.pg_get_functiondef(target);
  needle:='session_user IS DISTINCT FROM ''w2cpay_fa_witness_credential_rotation_pg_v2_rotator''';
  IF (length(definition)-length(replace(definition,needle,'')))/length(needle)<>1 THEN
    RAISE EXCEPTION 'raw rotation caller guard drift';
  END IF;
  EXECUTE replace(definition,needle,
    'session_user NOT IN (''w2cpay_fa_witness_credential_rotation_pg_v2_rotator'',''w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime'')');
END
$bind_raw_rotation_runtime$;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
  text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,
  text,text,text,bytea,text,bytea,text,bytea
) FROM w2cpay_fa_witness_credential_rotation_pg_v2_rotator;
RESET ROLE;

SET ROLE w2cpay_table_owner;
GRANT USAGE ON SCHEMA auth,audit TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT INSERT ON audit.audit_logs TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT USAGE ON SCHEMA infra TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT EXECUTE ON FUNCTION infra.uuid_v7() TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT EXECUTE ON FUNCTION infra.is_api_key_audit_text_safe(text)
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
RESET ROLE;
SET ROLE w2cpay_state_owner;
GRANT EXECUTE ON FUNCTION auth.consume_admin_step_up_grant(
  bytea,bytea,uuid,uuid,varchar,varchar,uuid,bytea,inet
) TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT EXECUTE ON FUNCTION auth.authorize_admin_tenant_command(uuid,uuid,varchar,uuid,boolean)
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
GRANT EXECUTE ON FUNCTION auth.build_admin_step_up_request_hash(varchar,varchar,uuid,bytea)
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2._assert_runtime_v2()
RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE runtime_role constant name:='w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime';
BEGIN
  IF session_user<>runtime_role OR NOT EXISTS(
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=runtime_role AND rolcanlogin AND
         NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
     ) OR NOT EXISTS(
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner' AND
         NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
     ) OR pg_catalog.has_database_privilege(runtime_role,current_database(),'TEMP') OR EXISTS(
       SELECT 1 FROM pg_catalog.pg_auth_members membership
       JOIN pg_catalog.pg_roles member_role ON member_role.oid=membership.member
       JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=membership.roleid
       WHERE member_role.rolname IN(runtime_role,'w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner') OR
         granted_role.rolname IN(runtime_role,'w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='credential writer runtime ACL drift';
  END IF;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.load_approved_writer_command_v2(
  requested_command_sha256 text,requested_command_id text,requested_actor_id text
) RETURNS TABLE(command_raw bytea,security_key_id text,security_signature bytea,
  operations_key_id text,operations_signature bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE security_row w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
DECLARE operations_row w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2%ROWTYPE;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2._assert_runtime_v2();
  IF current_setting('transaction_isolation')<>'read committed' OR current_setting('transaction_read_only')<>'off' OR
     current_setting('synchronous_commit')<>'on' OR current_setting('statement_timeout')<>'12s' OR current_setting('lock_timeout')<>'4s' THEN
    RAISE EXCEPTION USING ERRCODE='P2402',MESSAGE='credential writer transaction settings invalid';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
    'W2CPAY_ROTATION_WRITER_V2|'||length(requested_command_sha256)::text||':'||requested_command_sha256,11421991));

  -- Old approval-registration LOGIN roles are deliberately dormant before a
  -- writer may consume their immutable attestations. This closes the race in
  -- which a compromised approver could append an authority row after the
  -- authenticated writer service has started.
  IF EXISTS(
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN(
         'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
         'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver'
       ) AND rolcanlogin
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='credential approval registration remains enabled';
  END IF;
  SELECT requested_command_sha256,loaded.approval_role,loaded.command_id,loaded.actor_id,
    loaded.command_raw,loaded.key_id,loaded.signature,NULL::timestamptz
    INTO security_row
  FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(requested_command_sha256) loaded
  WHERE loaded.approval_role='SECURITY';
  SELECT requested_command_sha256,loaded.approval_role,loaded.command_id,loaded.actor_id,
    loaded.command_raw,loaded.key_id,loaded.signature,NULL::timestamptz
    INTO operations_row
  FROM w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(requested_command_sha256) loaded
  WHERE loaded.approval_role='OPERATIONS';
  IF security_row.command_sha256 IS NULL OR operations_row.command_sha256 IS NULL OR
     security_row.command_id<>requested_command_id OR security_row.actor_id<>requested_actor_id OR
     operations_row.command_id<>requested_command_id OR operations_row.actor_id<>requested_actor_id OR
     security_row.command_raw<>operations_row.command_raw THEN
    RAISE EXCEPTION USING ERRCODE='P2401',MESSAGE='credential writer approvals unavailable';
  END IF;
  RETURN QUERY SELECT security_row.command_raw,security_row.key_id,security_row.signature,
    operations_row.key_id,operations_row.signature;
END
$fn$;

CREATE FUNCTION w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.execute_writer_rotation_v2(
  expected_principal text,expected_policy_revision bigint,expected_old_manifest_sha256 text,
  expected_old_mapping_generation bigint,expected_old_client_spki_sha256 text,
  requested_new_manifest_sha256 text,requested_new_manifest_raw bytea,requested_https_authority text,
  requested_server_name text,requested_server_spki_sha256 text,requested_server_ca_bundle_sha256 text,
  requested_server_ca_generation bigint,requested_new_mapping_generation bigint,
  requested_new_client_spki_sha256 text,requested_client_certificate_chain_der bytea[],requested_credential_locator text,
  requested_command_id text,requested_actor_id text,requested_command_sha256 text,requested_command_raw bytea,
  requested_security_key_id text,requested_security_signature bytea,requested_operations_key_id text,
  requested_operations_signature bytea,requested_session_id uuid,requested_grant_hash bytea,
  requested_binding_hash bytea,requested_raw_body_hash bytea,requested_idempotency_hash bytea,
  requested_ip inet,requested_reason text,requested_request_id varchar,requested_user_agent varchar,
  requested_resource_id uuid,requested_route text
) RETURNS TABLE(principal_id text,new_policy_revision bigint,new_manifest_sha256 text,
  new_mapping_generation bigint,new_client_spki_sha256 text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE consume_status text; DECLARE challenge_id uuid; DECLARE grant_id uuid; DECLARE ignored timestamptz;
DECLARE request_hash bytea; DECLARE expected_route constant text:='/api/admin/v1/platform/witness-credentials/actions/rotate';
BEGIN
  PERFORM w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2._assert_runtime_v2();
  IF current_setting('transaction_isolation')<>'read committed' OR current_setting('transaction_read_only')<>'off' OR
     current_setting('synchronous_commit')<>'on' OR current_setting('statement_timeout')<>'12s' OR current_setting('lock_timeout')<>'4s' OR
     requested_route<>expected_route OR requested_resource_id<>'b938dc88-7f4c-4b6f-a9cc-04eb1ae631ef'::uuid OR
     requested_actor_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' OR
     octet_length(requested_idempotency_hash)<>32 OR octet_length(requested_raw_body_hash)<>32 THEN
    RAISE EXCEPTION USING ERRCODE='P2402',MESSAGE='credential writer request invalid';
  END IF;
  request_hash:=auth.build_admin_step_up_request_hash('witness.credential.rotate','WITNESS_CREDENTIAL',
    requested_resource_id,requested_raw_body_hash);
  IF request_hash IS NULL THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='credential writer request binding rejected';
  END IF;
  SELECT result_status,result_challenge_id,result_grant_id,result_consumed_at
    INTO consume_status,challenge_id,grant_id,ignored
  FROM auth.consume_admin_step_up_grant(requested_grant_hash,requested_binding_hash,requested_actor_id::uuid,
    requested_session_id,'witness.credential.rotate','WITNESS_CREDENTIAL',requested_resource_id,request_hash,requested_ip);
  IF consume_status<>'AUTHORIZED' OR NOT auth.authorize_admin_tenant_command(
    requested_actor_id::uuid,requested_session_id,'setting.write',NULL,true) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='credential writer authorization rejected';
  END IF;
  PERFORM w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
    expected_principal,expected_policy_revision,expected_old_manifest_sha256,expected_old_mapping_generation,
    expected_old_client_spki_sha256,requested_new_manifest_sha256,requested_new_manifest_raw,
    requested_https_authority,requested_server_name,requested_server_spki_sha256,requested_server_ca_bundle_sha256,
    requested_server_ca_generation,requested_new_mapping_generation,requested_new_client_spki_sha256,
    requested_client_certificate_chain_der,requested_credential_locator,requested_command_id,requested_actor_id,
    requested_command_sha256,requested_command_raw,requested_security_key_id,requested_security_signature,
    requested_operations_key_id,requested_operations_signature);
  INSERT INTO audit.audit_logs(user_id,action,resource_type,resource_id,new_data,reason,mfa_step_up_id,
    admin_step_up_grant_id,ip_address,user_agent,request_id,created_at)
  VALUES(requested_actor_id::uuid,'witness.credential.rotate','WITNESS_CREDENTIAL',requested_resource_id,
    jsonb_build_object('command_sha256',requested_command_sha256,'principal_id',expected_principal,
      'policy_revision',expected_policy_revision+1,'endpoint_manifest_sha256',requested_new_manifest_sha256,
      'client_mapping_generation',requested_new_mapping_generation,
      'client_certificate_spki_sha256',requested_new_client_spki_sha256,
      'idempotency_sha256',encode(requested_idempotency_hash,'hex')),
    requested_reason,challenge_id,grant_id,requested_ip,requested_user_agent,requested_request_id,statement_timestamp());
  RETURN QUERY SELECT expected_principal,expected_policy_revision+1,requested_new_manifest_sha256,
    requested_new_mapping_generation,requested_new_client_spki_sha256;
END
$fn$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2 FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2
  FROM w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.load_approved_writer_command_v2(text,text,text)
  TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.execute_writer_rotation_v2(
  text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,
  text,text,text,bytea,text,bytea,text,bytea,uuid,bytea,bytea,bytea,bytea,inet,text,varchar,varchar,uuid,text
) TO w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime;

RESET ROLE;
SET ROLE w2cpay_fa_witness_credential_rotation_pg_v2_owner;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(
  text,text,text,bytea,text,bytea
) FROM w2cpay_fa_witness_credential_rotation_pg_v2_security_approver;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(
  text,text,text,bytea,text,bytea
) FROM w2cpay_fa_witness_credential_rotation_pg_v2_security_approver;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(
  text,text,text,bytea,text,bytea
) FROM w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(
  text,text,text,bytea,text,bytea
) FROM w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver;
RESET ROLE;
ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_security_approver NOLOGIN;
ALTER ROLE w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver NOLOGIN;

RESET ROLE;
