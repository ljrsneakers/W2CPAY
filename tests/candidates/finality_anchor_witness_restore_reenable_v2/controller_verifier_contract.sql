\set ON_ERROR_STOP on

DO $contract$
DECLARE bad integer;
BEGIN
  IF to_regclass('w2cpay_finality_anchor_witness_restore_v2.controller_key_generations') IS NULL OR
     to_regclass('w2cpay_finality_anchor_witness_restore_v2.verified_reconciliations') IS NULL THEN
    RAISE EXCEPTION 'controller verifier authority tables missing';
  END IF;
  IF NOT (SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls
          FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_verifier') THEN
    RAISE EXCEPTION 'controller verifier role drift';
  END IF;
  IF NOT (SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls
          FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_key_rotator') THEN
    RAISE EXCEPTION 'controller key rotator role drift';
  END IF;
  SELECT count(*) INTO bad FROM information_schema.role_table_grants WHERE grantee='w2cpay_witness_restore_v2_verifier';
  IF bad<>0 OR has_database_privilege('w2cpay_witness_restore_v2_verifier',current_database(),'TEMP') THEN
    RAISE EXCEPTION 'controller verifier direct database privilege';
  END IF;
  SELECT count(*) INTO bad FROM information_schema.role_table_grants WHERE grantee='w2cpay_witness_restore_v2_key_rotator';
  IF bad<>0 OR has_database_privilege('w2cpay_witness_restore_v2_key_rotator',current_database(),'TEMP') THEN
    RAISE EXCEPTION 'controller key rotator direct database privilege';
  END IF;
  IF has_function_privilege('w2cpay_witness_restore_v2_controller',
       'w2cpay_finality_anchor_witness_restore_v2.record_reconciliation_v2(text,text,bigint,bytea)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_verifier',
       'w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(text,text,bigint,text,text,text,bytea)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_verifier',
       'w2cpay_finality_anchor_witness_restore_v2.record_verified_reconciliation_v2(text,text,bigint,text,bigint,bytea,text,bytea,text,bytea,bigint,bigint)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_verifier',
       'w2cpay_finality_anchor_witness_restore_v2.resolve_verified_reconciliation_v2(text,text,bigint,text,text,text,bytea)','EXECUTE') THEN
    RAISE EXCEPTION 'controller verifier function ACL drift';
  END IF;
  IF NOT has_function_privilege('w2cpay_witness_restore_v2_key_rotator',
       'w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(text,text,bigint,text,bytea,bigint,text,bytea)','EXECUTE') OR
     has_function_privilege('w2cpay_witness_restore_v2_key_rotator',
       'w2cpay_finality_anchor_witness_restore_v2.record_verified_reconciliation_v2(text,text,bigint,text,bigint,bytea,text,bytea,text,bytea,bigint,bigint)','EXECUTE') THEN
    RAISE EXCEPTION 'controller key rotator function ACL drift';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_SQL_CONTRACT_OK|1';
END
$contract$;

ALTER ROLE w2cpay_witness_restore_v2_verifier CREATEROLE;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_verifier;
DO $verifier_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(
      'deployment.candidate','principal.candidate',2,'controller.candidate',repeat('0',64),repeat('1',64),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'high-privilege restore verifier was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$verifier_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_verifier NOCREATEROLE;

GRANT SELECT ON w2cpay_finality_anchor_witness_restore_v2.verified_reconciliations
  TO w2cpay_witness_restore_v2_verifier;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_verifier;
DO $verifier_table_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(
      'deployment.candidate','principal.candidate',2,'controller.candidate',repeat('0',64),repeat('1',64),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'restore verifier with direct table access was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$verifier_table_drift$;
RESET SESSION AUTHORIZATION;
REVOKE SELECT ON w2cpay_finality_anchor_witness_restore_v2.verified_reconciliations
  FROM w2cpay_witness_restore_v2_verifier;

ALTER ROLE w2cpay_witness_restore_v2_owner LOGIN;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_verifier;
DO $service_owner_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(
      'deployment.candidate','principal.candidate',2,'controller.candidate',repeat('0',64),repeat('1',64),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'login-capable restore service owner was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$service_owner_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_owner NOLOGIN;

GRANT w2cpay_witness_restore_v2_acl_drift TO w2cpay_witness_restore_v2_verifier;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_verifier;
DO $verifier_membership_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2(
      'deployment.candidate','principal.candidate',2,'controller.candidate',repeat('0',64),repeat('1',64),convert_to('{}','UTF8'));
    RAISE EXCEPTION 'restore verifier role membership was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$verifier_membership_drift$;
RESET SESSION AUTHORIZATION;
REVOKE w2cpay_witness_restore_v2_acl_drift FROM w2cpay_witness_restore_v2_verifier;

ALTER ROLE w2cpay_witness_restore_v2_key_rotator CREATEROLE;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_key_rotator;
DO $rotator_role_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(
      'deployment.candidate','principal.candidate',1,'controller.candidate',decode(repeat('11',32),'hex'),
      2,'controller.next',decode(repeat('22',32),'hex'));
    RAISE EXCEPTION 'high-privilege restore key rotator was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$rotator_role_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_key_rotator NOCREATEROLE;

GRANT w2cpay_witness_restore_v2_acl_drift TO w2cpay_witness_restore_v2_key_rotator;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_key_rotator;
DO $rotator_membership_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(
      'deployment.candidate','principal.candidate',1,'controller.candidate',decode(repeat('11',32),'hex'),
      2,'controller.next',decode(repeat('22',32),'hex'));
    RAISE EXCEPTION 'restore key rotator role membership was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$rotator_membership_drift$;
RESET SESSION AUTHORIZATION;
REVOKE w2cpay_witness_restore_v2_acl_drift FROM w2cpay_witness_restore_v2_key_rotator;

GRANT SELECT ON w2cpay_finality_anchor_witness_restore_v2.controller_key_generations
  TO w2cpay_witness_restore_v2_key_rotator;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_key_rotator;
DO $rotator_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(
      'deployment.candidate','principal.candidate',1,'controller.candidate',decode(repeat('11',32),'hex'),
      2,'controller.next',decode(repeat('22',32),'hex'));
    RAISE EXCEPTION 'restore key rotator with direct table access was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$rotator_drift$;
RESET SESSION AUTHORIZATION;
REVOKE SELECT ON w2cpay_finality_anchor_witness_restore_v2.controller_key_generations
  FROM w2cpay_witness_restore_v2_key_rotator;

DO $dynamic_acl$
BEGIN
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_OWNER_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_DYNAMIC_MEMBERSHIP_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_VERIFIER_OBJECT_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_ROTATOR_ROLE_ACL_OK|1';
END
$dynamic_acl$;
