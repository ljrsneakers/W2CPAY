-- ISOLATED CANDIDATE ONLY. Install after restore-reenable V2 and promotion PG V3.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_enable_v3_runtime') THEN
    CREATE ROLE w2cpay_fa_promotion_enable_v3_runtime LOGIN PASSWORD 'candidate-enable-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='w2cpay_fa_promotion_enable_v3_resolver') THEN
    CREATE ROLE w2cpay_fa_promotion_enable_v3_resolver LOGIN PASSWORD 'candidate-enable-resolver-only'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  END IF;
END $do$;

ALTER ROLE w2cpay_fa_promotion_enable_v3_runtime SET default_transaction_read_only='on';
ALTER ROLE w2cpay_fa_promotion_enable_v3_runtime SET statement_timeout='8s';
ALTER ROLE w2cpay_fa_promotion_enable_v3_runtime SET lock_timeout='4s';
ALTER ROLE w2cpay_fa_promotion_enable_v3_resolver SET default_transaction_read_only='on';
ALTER ROLE w2cpay_fa_promotion_enable_v3_resolver SET statement_timeout='8s';
ALTER ROLE w2cpay_fa_promotion_enable_v3_resolver SET lock_timeout='4s';
DO $do$ BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM w2cpay_fa_promotion_enable_v3_runtime',current_database());
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM w2cpay_fa_promotion_enable_v3_resolver',current_database());
END $do$;

SET ROLE w2cpay_fa_promotion_v3_owner;
GRANT SELECT ON
  w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3,
  w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3
TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_generation_receipt_for_enable_v3(
  p_request_sha text
) RETURNS TABLE(
  deployment_root_id text,principal_id text,external_incarnation bigint,
  new_cluster_epoch bigint,new_authorization_generation bigint,witness_key_id text,
  advance_request_raw bytea,receipt_raw bytea
) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE stored w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3%ROWTYPE;
BEGIN
  IF session_user NOT IN ('w2cpay_fa_promotion_enable_v3_runtime','w2cpay_fa_promotion_enable_v3_resolver') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='enable runtime required'; END IF;
  SELECT * INTO STRICT stored FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3
  WHERE advance_request_sha256=p_request_sha FOR SHARE;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3
  WHERE witness_generation_keys_v3.witness_key_id=stored.witness_key_id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='historical witness key missing'; END IF;
  RETURN QUERY SELECT stored.deployment_root_id,stored.principal_id,stored.external_incarnation,
    stored.new_cluster_epoch,stored.new_authorization_generation,stored.witness_key_id,
    stored.advance_request_raw,stored.receipt_raw;
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_generation_receipt_for_enable_v3(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_generation_receipt_for_enable_v3(text) TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_fa_exact_pg_v2_owner;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_promoted_authority_for_enable_v3(
  p_root text,p_principal text,p_epoch bigint,p_generation bigint
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE fence_row w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
BEGIN
  IF session_user NOT IN ('w2cpay_fa_promotion_enable_v3_runtime','w2cpay_fa_promotion_enable_v3_resolver') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='enable runtime required'; END IF;
  SELECT * INTO STRICT fence_row FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 WHERE singleton FOR SHARE;
  IF fence_row.deployment_root_id<>p_root OR fence_row.cluster_epoch<>p_epoch OR fence_row.authorization_generation<>p_generation THEN
    RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='HA fence is not promoted';
  END IF;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
  WHERE principal_id=p_principal AND authorization_generation=p_generation AND active FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='principal generation is not promoted'; END IF;
  RETURN true;
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_promoted_authority_for_enable_v3(text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._lock_promoted_authority_for_enable_v3(text,text,bigint,bigint) TO w2cpay_witness_restore_v2_owner;
CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._read_promoted_authority_for_enable_v3(
  p_root text,p_principal text,p_epoch bigint,p_generation bigint
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE fence_row w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3%ROWTYPE;
BEGIN
  IF session_user<>'w2cpay_fa_promotion_enable_v3_resolver' THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='enable resolver required'; END IF;
  SELECT * INTO STRICT fence_row FROM w2cpay_finality_anchor_exact_ledger_pg_v2.ha_fence_state_v3 WHERE singleton;
  IF fence_row.deployment_root_id<>p_root OR fence_row.cluster_epoch<>p_epoch OR fence_row.authorization_generation<>p_generation THEN RETURN false; END IF;
  RETURN EXISTS(SELECT 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations
    WHERE principal_id=p_principal AND authorization_generation=p_generation AND active);
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._read_promoted_authority_for_enable_v3(text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_exact_ledger_pg_v2._read_promoted_authority_for_enable_v3(text,text,bigint,bigint) TO w2cpay_witness_restore_v2_owner;
RESET ROLE;

SET ROLE w2cpay_witness_restore_v2_owner;
SET search_path=pg_catalog;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_restore_v2._assert_promotion_enable_acl_v3(
  p_expected_role name,p_allowed regprocedure[]
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE runtime_ok boolean; owner_ok boolean;
BEGIN
  SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls INTO runtime_ok
  FROM pg_roles WHERE rolname=p_expected_role;
  SELECT NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND
         NOT rolreplication AND NOT rolbypassrls INTO owner_ok
  FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_owner';
  IF session_user<>p_expected_role OR runtime_ok IS DISTINCT FROM true OR
     owner_ok IS DISTINCT FROM true OR
     has_database_privilege(p_expected_role,current_database(),'TEMP') OR
     EXISTS (
       SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member
       WHERE g.rolname IN (p_expected_role,'w2cpay_witness_restore_v2_owner') OR
             u.rolname IN (p_expected_role,'w2cpay_witness_restore_v2_owner')
     ) OR
     EXISTS (
       SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             (has_table_privilege(p_expected_role,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
              has_any_column_privilege(p_expected_role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))
     ) OR
     EXISTS (
       SELECT 1 FROM pg_namespace n
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             n.nspname<>'w2cpay_finality_anchor_witness_restore_v2' AND
             has_schema_privilege(p_expected_role,n.oid,'USAGE')
     ) OR
     EXISTS (
       SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
       WHERE n.nspname LIKE 'w2cpay\_%' ESCAPE '\' AND
             has_schema_privilege(p_expected_role,n.oid,'USAGE') AND
             NOT (p.oid::regprocedure=ANY(p_allowed)) AND has_function_privilege(p_expected_role,p.oid,'EXECUTE')
     ) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='promotion enable service ACL drift';
  END IF;
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_restore_v2._assert_promotion_enable_acl_v3(name,regprocedure[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
  p_deployment text,
  p_principal text,
  p_incarnation bigint,
  p_manifest_sha text,
  p_advance_request_sha text,
  p_new_epoch bigint,
  p_new_generation bigint,
  p_receipt_raw bytea
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog AS $fn$
DECLARE
  restore_row w2cpay_finality_anchor_witness_restore_v2.restore_roots%ROWTYPE;
  receipt_row record;
  request_json jsonb;
  receipt_json jsonb;
  now_micros bigint;
  workflow_root text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_restore_v2._assert_promotion_enable_acl_v3(
    'w2cpay_fa_promotion_enable_v3_runtime',
    ARRAY['w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea)'::regprocedure]);
  IF session_user<>'w2cpay_fa_promotion_enable_v3_runtime' OR
     p_deployment !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     p_principal !~ '^[a-z0-9][a-z0-9._:-]{2,127}$' OR
     p_incarnation<1 OR p_new_epoch<1 OR p_new_generation<1 OR
     p_manifest_sha !~ '^[0-9a-f]{64}$' OR
     p_advance_request_sha !~ '^[0-9a-f]{64}$' OR
     octet_length(p_receipt_raw)<2 OR octet_length(p_receipt_raw)>32768 THEN
    RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='promotion enable selector conflict';
  END IF;

  SELECT * INTO STRICT restore_row
  FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots
  WHERE deployment_root_id=p_deployment AND principal_id=p_principal
  FOR UPDATE;
  now_micros:=floor(extract(epoch FROM clock_timestamp())*1000000)::bigint;
  IF restore_row.phase<>'RECONCILED' OR
     restore_row.external_incarnation<>p_incarnation OR
     restore_row.reconciliation_manifest_sha256<>p_manifest_sha OR
     encode(public.digest(restore_row.reconciliation_manifest_raw,'sha256'),'hex')<>p_manifest_sha OR
     now_micros>=restore_row.evidence_valid_through_unix_micros THEN
    RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='restore authority is not reconciled and current';
  END IF;

  SELECT * INTO STRICT receipt_row
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_generation_receipt_for_enable_v3(p_advance_request_sha);
  IF receipt_row.deployment_root_id<>p_deployment OR
     receipt_row.principal_id<>p_principal OR
     receipt_row.external_incarnation<>p_incarnation OR
     receipt_row.new_cluster_epoch<>p_new_epoch OR
     receipt_row.new_authorization_generation<>p_new_generation OR
     receipt_row.receipt_raw<>p_receipt_raw THEN
    RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='promotion journal mismatch';
  END IF;
  request_json:=convert_from(receipt_row.advance_request_raw,'UTF8')::jsonb;
  receipt_json:=convert_from(receipt_row.receipt_raw,'UTF8')::jsonb;
  IF request_json->>'schema'<>'w2cpay.finality-anchor-witness-generation-advance.v3' OR
     request_json->>'deployment_root_id'<>p_deployment OR
     request_json->>'principal_id'<>p_principal OR
     (request_json->>'external_incarnation')::bigint<>p_incarnation OR
     request_json->>'restore_manifest_sha256'<>p_manifest_sha OR
     (request_json->>'new_cluster_epoch')::bigint<>p_new_epoch OR
     (request_json->>'new_authorization_generation')::bigint<>p_new_generation OR
     receipt_json->>'schema'<>'w2cpay.finality-anchor-witness-generation-advance-receipt.v3' OR
     receipt_json->>'advance_request_sha256'<>p_advance_request_sha OR
     receipt_json->>'witness_key_id'<>receipt_row.witness_key_id THEN
    RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='promotion canonical journal mismatch';
  END IF;
  PERFORM w2cpay_finality_anchor_exact_ledger_pg_v2._lock_promoted_authority_for_enable_v3(
    p_deployment,p_principal,p_new_epoch,p_new_generation);

  UPDATE w2cpay_finality_anchor_witness_restore_v2.restore_roots
  SET phase='ENABLED',enabled_at=clock_timestamp()
  WHERE deployment_root_id=p_deployment AND principal_id=p_principal AND phase='RECONCILED';
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P3201',MESSAGE='restore enable lost compare-and-set'; END IF;
  UPDATE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings SET active=true WHERE principal_id=p_principal;
  UPDATE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings SET active=true WHERE principal_id=p_principal;
  SELECT business_root_id INTO STRICT workflow_root
  FROM w2cpay_finality_anchor_witness_restore_v2.restore_workflow_bindings
  WHERE deployment_root_id=p_deployment AND principal_id=p_principal FOR SHARE;
  UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=true WHERE business_root_id=workflow_root;
  RETURN true;
END $fn$;

REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
  p_deployment text,p_principal text,p_incarnation bigint,p_manifest_sha text,
  p_advance_request_sha text,p_new_epoch bigint,p_new_generation bigint,p_receipt_raw bytea
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE r w2cpay_finality_anchor_witness_restore_v2.restore_roots%ROWTYPE; stored record; workflow_root text;
DECLARE dispatch_active boolean; fence_active boolean; workflow_active boolean;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_restore_v2._assert_promotion_enable_acl_v3(
    'w2cpay_fa_promotion_enable_v3_resolver',
    ARRAY['w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea)'::regprocedure]);
  IF session_user<>'w2cpay_fa_promotion_enable_v3_resolver' THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='enable resolver required'; END IF;
  SELECT * INTO r FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots
  WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  IF NOT FOUND THEN RETURN 'CONFLICT'; END IF;
  SELECT deployment_root_id,principal_id,external_incarnation,new_cluster_epoch,
         new_authorization_generation,witness_key_id,advance_request_raw,receipt_raw
  INTO STRICT stored
  FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3
  WHERE advance_request_sha256=p_advance_request_sha;
  PERFORM 1 FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_keys_v3
  WHERE witness_key_id=stored.witness_key_id;
  IF NOT FOUND THEN RETURN 'CONFLICT'; END IF;
  IF NOT w2cpay_finality_anchor_exact_ledger_pg_v2._read_promoted_authority_for_enable_v3(
    p_deployment,p_principal,p_new_epoch,p_new_generation) THEN RETURN 'CONFLICT'; END IF;
  IF r.external_incarnation<>p_incarnation OR r.reconciliation_manifest_sha256<>p_manifest_sha OR
     encode(public.digest(r.reconciliation_manifest_raw,'sha256'),'hex')<>p_manifest_sha OR
     stored.deployment_root_id<>p_deployment OR stored.principal_id<>p_principal OR
     stored.external_incarnation<>p_incarnation OR stored.new_cluster_epoch<>p_new_epoch OR
     stored.new_authorization_generation<>p_new_generation OR stored.receipt_raw<>p_receipt_raw THEN
    RETURN 'CONFLICT';
  END IF;
  SELECT active INTO STRICT dispatch_active FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id=p_principal;
  SELECT active INTO STRICT fence_active FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id=p_principal;
  SELECT business_root_id INTO STRICT workflow_root FROM w2cpay_finality_anchor_witness_restore_v2.restore_workflow_bindings WHERE deployment_root_id=p_deployment AND principal_id=p_principal;
  SELECT active INTO STRICT workflow_active FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id=workflow_root;
  IF r.phase='ENABLED' AND dispatch_active AND fence_active AND workflow_active THEN RETURN 'EXACT_ENABLED'; END IF;
  IF r.phase='RECONCILED' AND NOT dispatch_active AND NOT fence_active AND NOT workflow_active THEN RETURN 'NOT_COMMITTED'; END IF;
  RETURN 'CONFLICT';
END $fn$;
REVOKE ALL ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea) FROM PUBLIC;
RESET ROLE;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_fa_promotion_enable_v3_runtime;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea) TO w2cpay_fa_promotion_enable_v3_runtime;
GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_restore_v2 TO w2cpay_fa_promotion_enable_v3_resolver;
GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea) TO w2cpay_fa_promotion_enable_v3_resolver;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text) FROM w2cpay_witness_restore_v2_controller;

REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM w2cpay_fa_promotion_enable_v3_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM w2cpay_fa_promotion_enable_v3_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_witness_restore_v2 FROM w2cpay_fa_promotion_enable_v3_resolver;
REVOKE ALL ON ALL TABLES IN SCHEMA w2cpay_finality_anchor_exact_ledger_pg_v2 FROM w2cpay_fa_promotion_enable_v3_resolver;
