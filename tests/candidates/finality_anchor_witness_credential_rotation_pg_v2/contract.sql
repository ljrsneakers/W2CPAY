\set ON_ERROR_STOP on

DO $contract$
DECLARE entry regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text)'::regprocedure;
DECLARE approved_entry regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text,text,text,text,bytea,text,bytea,text,bytea)'::regprocedure;
DECLARE security_entry regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE operations_entry regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE security_resolver regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE operations_resolver regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE registration_helper regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2._register_rotation_approval_v2(text,text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE resolution_helper regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2._resolve_rotation_approval_v2(text,text,text,text,bytea,text,bytea)'::regprocedure;
DECLARE approval_lock_helper regprocedure :=
  'w2cpay_finality_anchor_witness_credential_rotation_pg_v2._lock_rotation_approval_v2(text,text)'::regprocedure;
DECLARE manifest_helper regprocedure :=
  'w2cpay_finality_anchor_witness_intent_pg_v2._rotate_endpoint_manifest_v2(text,bigint,text,text,bytea,text,text,text,text,bigint,text,bigint)'::regprocedure;
DECLARE mapping_helper regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_pg_v2._rotate_client_mapping_v2(text,bigint,text,bigint,text,bytea[],text,text,bigint)'::regprocedure;
DECLARE mapping_trigger regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_pg_v2._protected_mapping_rotation_v2()'::regprocedure;
DECLARE guard regprocedure :=
  'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._assert_no_armed_for_principal_v2(text)'::regprocedure;
DECLARE entry_definition text;
DECLARE approved_definition text;
DECLARE manifest_definition text;
DECLARE mapping_definition text;
DECLARE role_state record;
DECLARE relation record;
BEGIN
  SELECT pg_get_functiondef(entry) INTO entry_definition;
  SELECT pg_get_functiondef(approved_entry) INTO approved_definition;
  SELECT pg_get_functiondef(manifest_helper) INTO manifest_definition;
  SELECT pg_get_functiondef(mapping_helper) INTO mapping_definition;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = entry::oid AND procedure.prosecdef AND procedure.provolatile = 'v' AND
      owner_role.rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_owner' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = approved_entry::oid AND procedure.prosecdef AND procedure.provolatile = 'v' AND
      owner_role.rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_owner' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = manifest_helper::oid AND procedure.prosecdef AND
      owner_role.rolname = 'w2cpay_fa_witness_intent_pg_v2_owner' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = procedure.proowner
    WHERE procedure.oid = mapping_helper::oid AND procedure.prosecdef AND
      owner_role.rolname = 'w2cpay_fa_witness_dispatch_pg_v2_owner' AND
      procedure.proconfig @> ARRAY['search_path=pg_catalog']::text[]
  ) THEN
    RAISE EXCEPTION 'credential rotation owner/security/search_path drifted';
  END IF;

  SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
  INTO role_state FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_owner';
  IF NOT FOUND OR role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
     role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls THEN
    RAISE EXCEPTION 'credential rotation owner attributes drifted';
  END IF;
  SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
  INTO role_state FROM pg_catalog.pg_roles
  WHERE rolname = 'w2cpay_fa_witness_credential_rotation_pg_v2_rotator';
  IF NOT FOUND OR NOT role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
     role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls OR
     pg_catalog.has_database_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', current_database(), 'TEMP'
     ) THEN
    RAISE EXCEPTION 'credential rotation runtime attributes drifted';
  END IF;
  FOR role_state IN
    SELECT rolname,rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls
    FROM pg_catalog.pg_roles WHERE rolname IN (
      'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',
      'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver')
  LOOP
    IF NOT role_state.rolcanlogin OR role_state.rolsuper OR role_state.rolcreatedb OR
       role_state.rolcreaterole OR role_state.rolreplication OR role_state.rolbypassrls OR
       pg_catalog.has_database_privilege(role_state.rolname,current_database(),'TEMP') THEN
      RAISE EXCEPTION 'credential rotation approver attributes drifted for %',role_state.rolname;
    END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members membership
    JOIN pg_catalog.pg_roles member_role ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid = membership.roleid
    WHERE member_role.rolname LIKE 'w2cpay_fa_witness_credential_rotation_pg_v2_%' OR
          granted_role.rolname LIKE 'w2cpay_fa_witness_credential_rotation_pg_v2_%'
  ) THEN
    RAISE EXCEPTION 'credential rotation role membership drifted';
  END IF;

  IF pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', entry, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', approved_entry, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', manifest_helper, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', mapping_helper, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', security_entry, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', operations_entry, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver', security_entry, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver', security_resolver, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver', operations_entry, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver', operations_resolver, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver', operations_entry, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver', operations_resolver, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver', security_entry, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver', security_resolver, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_security_approver', registration_helper, 'EXECUTE'
     ) OR pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver', registration_helper, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_owner', manifest_helper, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_credential_rotation_pg_v2_owner', mapping_helper, 'EXECUTE'
     ) OR NOT pg_catalog.has_function_privilege(
       'w2cpay_fa_witness_intent_pg_v2_owner', guard, 'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'credential rotation EXECUTE graph drifted';
  END IF;

  FOR relation IN
    SELECT class.oid FROM pg_catalog.pg_class class
    JOIN pg_catalog.pg_namespace namespace ON namespace.oid = class.relnamespace
    WHERE namespace.nspname IN (
      'w2cpay_finality_anchor_witness_intent_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
      'w2cpay_finality_anchor_witness_credential_rotation_pg_v2'
    ) AND class.relkind IN ('r','p','v','m','S')
  LOOP
    IF pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', relation.oid, 'SELECT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', relation.oid, 'INSERT'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', relation.oid, 'UPDATE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', relation.oid, 'DELETE'
       ) OR pg_catalog.has_table_privilege(
         'w2cpay_fa_witness_credential_rotation_pg_v2_rotator', relation.oid, 'TRUNCATE'
       ) THEN
      RAISE EXCEPTION 'credential rotation runtime relation privilege leaked on %', relation.oid;
    END IF;
    IF pg_catalog.has_table_privilege('w2cpay_fa_witness_credential_rotation_pg_v2_security_approver',relation.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
       pg_catalog.has_table_privilege('w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver',relation.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
      RAISE EXCEPTION 'credential rotation approver relation privilege leaked on %',relation.oid;
    END IF;
  END LOOP;

  IF position('_rotate_endpoint_manifest_v2' IN entry_definition) = 0 OR
     position('_rotate_client_mapping_v2' IN entry_definition) <=
       position('_rotate_endpoint_manifest_v2' IN entry_definition) OR
     position('SELECT * INTO root' IN manifest_definition) = 0 OR
     position('SELECT * INTO old_manifest' IN manifest_definition) <=
       position('SELECT * INTO root' IN manifest_definition) OR
     position('_assert_no_armed_for_principal_v2' IN manifest_definition) <=
       position('SELECT * INTO old_manifest' IN manifest_definition) OR
     position('INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests' IN
       manifest_definition) <= position('_assert_no_armed_for_principal_v2' IN manifest_definition) OR
     position('UPDATE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots' IN
       manifest_definition) <= position('INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests' IN
       manifest_definition) OR
     position('SELECT * INTO mapping' IN mapping_definition) = 0 OR
     position('INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations' IN
       mapping_definition) <= position('SELECT * INTO mapping' IN mapping_definition) OR
     position('UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings' IN
       mapping_definition) <= position('INSERT INTO w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations' IN
       mapping_definition) THEN
    RAISE EXCEPTION 'credential rotation lock/write order drifted';
  END IF;

  IF position('_sha256_v2' IN approved_definition)=0 OR
     position('rotation_approval_attestations_v2' IN approved_definition)=0 OR
     position('rotation_approval_attestations_v2' IN approved_definition) >
       position('rotate_client_credential_v2' IN approved_definition) OR
     position('rotate_client_credential_v2' IN approved_definition)=0 OR
     position('INSERT INTO w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2' IN approved_definition) <=
       position('rotate_client_credential_v2' IN approved_definition) OR
     NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_trigger trigger
       WHERE trigger.tgrelid='w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2'::regclass
         AND trigger.tgname='immutable_approved_rotation_audit_v2' AND NOT trigger.tgisinternal
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_trigger trigger
       WHERE trigger.tgrelid='w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2'::regclass
         AND trigger.tgname='immutable_rotation_approval_attestations_v2' AND NOT trigger.tgisinternal
     ) THEN
    RAISE EXCEPTION 'approved rotation audit contract drifted';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger trigger
    WHERE trigger.tgrelid =
      'w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings'::regclass AND
      trigger.tgname = 'protected_current_client_spki_mappings' AND NOT trigger.tgisinternal
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger trigger
    WHERE trigger.tgrelid =
      'w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings'::regclass AND
      trigger.tgname = 'immutable_current_client_spki_mappings' AND NOT trigger.tgisinternal
  ) THEN
    RAISE EXCEPTION 'credential mapping trigger contract drifted';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc procedure
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(procedure.proacl, pg_catalog.acldefault('f', procedure.proowner))
    ) privilege
    WHERE procedure.oid IN (entry::oid, approved_entry::oid, security_entry::oid, operations_entry::oid,
                            security_resolver::oid, operations_resolver::oid, registration_helper::oid,
                            resolution_helper::oid, approval_lock_helper::oid, manifest_helper::oid,
                            mapping_helper::oid, mapping_trigger::oid) AND
      privilege.grantee = 0 AND privilege.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC EXECUTE leaked on credential rotation functions';
  END IF;
END
$contract$;

SELECT 'FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_CONTRACT_OK|1';
