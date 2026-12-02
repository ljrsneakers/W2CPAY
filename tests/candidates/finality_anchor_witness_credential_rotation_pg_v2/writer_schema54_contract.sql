\set ON_ERROR_STOP on

DO $contract$
DECLARE runtime name:='w2cpay_fa_witness_credential_rotation_writer_pg_v2_runtime';
DECLARE owner_role name:='w2cpay_fa_witness_credential_rotation_writer_pg_v2_owner';
DECLARE approval_loader regprocedure:=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2._load_writer_approvals_v2(text)'::regprocedure;
DECLARE load_entry regprocedure:=
  'w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.load_approved_writer_command_v2(text,text,text)'::regprocedure;
DECLARE execute_entry regprocedure:=
  'w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.execute_writer_rotation_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea,uuid,bytea,bytea,bytea,bytea,inet,text,character varying,character varying,uuid,text)'::regprocedure;
DECLARE approved_rotation regprocedure:=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea)'::regprocedure;
DECLARE definition text;
BEGIN
  IF (SELECT version FROM public.schema_migrations)<>54 OR
     NOT EXISTS(SELECT 1 FROM auth.admin_step_up_actions WHERE action_code='witness.credential.rotate' AND
       resource_type='WITNESS_CREDENTIAL' AND permission_code='setting.write' AND scope_policy='PLATFORM_ONLY' AND
       http_method='POST' AND route_template='/api/admin/v1/platform/witness-credentials/actions/rotate' AND
       collection_resource_id IS NULL AND status='ACTIVE') OR
     NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=runtime AND rolcanlogin AND NOT rolsuper AND
       NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls) OR
     NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=owner_role AND NOT rolcanlogin AND NOT rolsuper AND
       NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls) OR
     pg_catalog.has_database_privilege(runtime,current_database(),'TEMP') OR
     NOT pg_catalog.has_function_privilege(runtime,load_entry,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(runtime,execute_entry,'EXECUTE') OR
     NOT pg_catalog.has_schema_privilege(owner_role,'auth','USAGE') OR
     NOT pg_catalog.has_schema_privilege(owner_role,'audit','USAGE') OR
     NOT pg_catalog.has_schema_privilege(owner_role,'infra','USAGE') OR
     NOT pg_catalog.has_table_privilege(owner_role,'audit.audit_logs','INSERT') OR
     NOT pg_catalog.has_function_privilege(owner_role,'infra.uuid_v7()'::regprocedure,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(owner_role,
       'infra.is_api_key_audit_text_safe(text)'::regprocedure,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(owner_role,
       'auth.consume_admin_step_up_grant(bytea,bytea,uuid,uuid,character varying,character varying,uuid,bytea,inet)'::regprocedure,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(owner_role,
       'auth.authorize_admin_tenant_command(uuid,uuid,character varying,uuid,boolean)'::regprocedure,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(owner_role,
       'auth.build_admin_step_up_request_hash(character varying,character varying,uuid,bytea)'::regprocedure,'EXECUTE') OR
     NOT pg_catalog.has_function_privilege(owner_role,approval_loader,'EXECUTE') OR
     pg_catalog.has_function_privilege(0,approval_loader,'EXECUTE') OR
     pg_catalog.has_function_privilege(runtime,
       'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea)'::regprocedure,'EXECUTE') OR
     pg_catalog.has_function_privilege(runtime,
       'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text)'::regprocedure,'EXECUTE') OR
     EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver') AND rolcanlogin) THEN
    RAISE EXCEPTION 'credential writer Schema54 contract failed';
  END IF;
  definition:=pg_catalog.pg_get_functiondef(approval_loader);
  IF position('FOR SHARE' IN definition)=0 OR
     definition ~* '\m(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|COPY|CALL)\M' THEN
    RAISE EXCEPTION 'writer approval lock helper contract drift';
  END IF;
  definition:=pg_catalog.pg_get_functiondef(approved_rotation);
  IF position('w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2' IN definition)=0 THEN
    RAISE EXCEPTION 'approved rotation runtime ACL allowlist drift';
  END IF;
  SELECT pg_catalog.pg_get_functiondef(execute_entry) INTO definition;
  IF position('consume_admin_step_up_grant' IN definition)=0 OR
     position('authorize_admin_tenant_command' IN definition)=0 OR
     position('rotate_approved_client_credential_v2' IN definition)=0 OR
     position('INSERT INTO audit.audit_logs' IN definition)=0 OR
     position('consume_admin_step_up_grant' IN definition)>
       position('rotate_approved_client_credential_v2' IN definition) OR
     position('rotate_approved_client_credential_v2' IN definition)>
       position('INSERT INTO audit.audit_logs' IN definition) THEN
    RAISE EXCEPTION 'credential writer atomic call order drift';
  END IF;
END
$contract$;

SELECT 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_SCHEMA54_CONTRACT_OK|1';
