\set ON_ERROR_STOP on
-- Read-only Schema54 legacy manifest. This neither creates M55 objects nor
-- authorizes Schema55. Run only on an exact clean PostgreSQL 16 Schema54 DB.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL client_encoding = 'UTF8';
SET LOCAL standard_conforming_strings = on;
SET LOCAL extra_float_digits = 3;
DO $guard$ DECLARE version_value bigint;dirty_value boolean;function_count integer;BEGIN
 IF pg_catalog.current_setting('server_version_num')::integer<>160014 THEN RAISE EXCEPTION 'SQL086 requires PostgreSQL 16.14 exactly';END IF;
 SELECT version,dirty INTO STRICT version_value,dirty_value FROM public.schema_migrations;
 IF version_value<>54 OR dirty_value THEN RAISE EXCEPTION 'SQL086 requires exact clean Schema54';END IF;
 IF pg_catalog.pg_is_in_recovery() THEN RAISE EXCEPTION 'SQL086 requires a disposable primary';END IF;
 IF pg_catalog.current_setting('transaction_read_only')<>'on' OR pg_catalog.current_setting('transaction_isolation')<>'repeatable read' THEN RAISE EXCEPTION 'SQL086 transaction boundary changed';END IF;
 IF pg_catalog.current_setting('search_path')<>'pg_catalog' OR pg_catalog.current_setting('TimeZone')<>'UTC'
  OR pg_catalog.current_setting('DateStyle')<>'ISO, YMD' OR pg_catalog.current_setting('client_encoding')<>'UTF8'
  OR pg_catalog.current_setting('standard_conforming_strings')<>'on' OR pg_catalog.current_setting('extra_float_digits')<>'3'
  THEN RAISE EXCEPTION 'SQL086 canonical GUC contract changed';END IF;
 IF pg_catalog.to_regprocedure('payments.process_paid_reconciliation_v1(integer)') IS NULL
  OR pg_catalog.to_regprocedure('payments.process_finalized_tron_cumulative_matches_v2(integer)') IS NULL THEN RAISE EXCEPTION 'legacy function missing';END IF;
 SELECT pg_catalog.count(*) INTO function_count FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='payments' AND p.proname IN('process_paid_reconciliation_v1','process_finalized_tron_cumulative_matches_v2');
 IF function_count<>2 THEN RAISE EXCEPTION 'legacy overload or duplicate exists';END IF;
END $guard$;

DO $pgcrypto_guard$
DECLARE extension_oid oid; extension_count integer;
BEGIN
 SELECT pg_catalog.count(*) INTO extension_count FROM pg_catalog.pg_extension e WHERE e.extname='pgcrypto';
 IF extension_count<>1 THEN RAISE EXCEPTION 'SQL086 requires exactly one pgcrypto extension';END IF;
 SELECT e.oid INTO STRICT extension_oid FROM pg_catalog.pg_extension e WHERE e.extname='pgcrypto';
 IF EXISTS (
  SELECT 1 FROM (VALUES
   ('public.digest(bytea,text)'::text),
   ('public.digest(text,text)'),
   ('public.gen_random_bytes(integer)')) required(signature)
  WHERE pg_catalog.to_regprocedure(required.signature) IS NULL
     OR NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_depend d
      WHERE d.classid='pg_catalog.pg_proc'::regclass
        AND d.objid=pg_catalog.to_regprocedure(required.signature)::oid
        AND d.refclassid='pg_catalog.pg_extension'::regclass
        AND d.refobjid=extension_oid AND d.deptype='e')) THEN
  RAISE EXCEPTION 'SQL086 required pgcrypto overload missing or not extension-owned';
 END IF;
 IF EXISTS (
  SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_proc p ON p.oid=d.objid
  WHERE d.classid='pg_catalog.pg_proc'::regclass
    AND d.refclassid='pg_catalog.pg_extension'::regclass
    AND d.refobjid=extension_oid AND d.deptype='e'
    AND p.proname IN('digest','gen_random_bytes')
    AND p.oid NOT IN(
      'public.digest(bytea,text)'::regprocedure::oid,
      'public.digest(text,text)'::regprocedure::oid,
      'public.gen_random_bytes(integer)'::regprocedure::oid)) THEN
  RAISE EXCEPTION 'SQL086 unexpected extension-owned pgcrypto overload';
 END IF;
END $pgcrypto_guard$;

DO $exact_contract$ DECLARE proc_row record;denied_role text;BEGIN
 IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles r WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner'))<>2
  OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner')
   AND (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR r.rolconnlimit<>-1)) THEN
  RAISE EXCEPTION 'legacy owner role attributes drift';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname='w2cpay_reconciler' AND NOT r.rolcanlogin AND NOT r.rolinherit
  AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls AND r.rolconnlimit=-1) THEN
  RAISE EXCEPTION 'legacy reconciler role attributes drift';END IF;
 SELECT owner_role.rolname owner_name,language_name.lanname,q.prokind,q.proretset,q.prosecdef,q.proleakproof,q.proisstrict,
  q.provolatile,q.proparallel,q.pronargs,q.pronargdefaults,q.provariadic,q.proconfig,pg_catalog.pg_get_function_result(q.oid) result_type
 INTO STRICT proc_row FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=q.proowner
 JOIN pg_catalog.pg_language language_name ON language_name.oid=q.prolang WHERE q.oid='payments.process_paid_reconciliation_v1(integer)'::regprocedure;
 IF proc_row.owner_name<>'w2cpay_state_owner' OR proc_row.lanname<>'plpgsql' OR proc_row.prokind<>'f' OR NOT proc_row.proretset OR NOT proc_row.prosecdef OR proc_row.proleakproof OR proc_row.proisstrict
  OR proc_row.provolatile<>'v' OR proc_row.proparallel<>'u' OR proc_row.pronargs<>1 OR proc_row.pronargdefaults<>0 OR proc_row.provariadic<>0
  OR proc_row.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, payments, chain, infra, public, pg_temp','TimeZone=UTC','DateStyle=ISO, YMD','row_security=on']::text[]
  OR proc_row.result_type<>'TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)' THEN RAISE EXCEPTION 'M29 V1 exact catalog contract drift';END IF;
 IF NOT pg_catalog.has_function_privilege('w2cpay_reconciler','payments.process_paid_reconciliation_v1(integer)','EXECUTE')
  OR pg_catalog.has_function_privilege('public','payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN RAISE EXCEPTION 'M29 V1 positive/PUBLIC ACL drift';END IF;
 FOREACH denied_role IN ARRAY ARRAY['w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_auth','w2cpay_bootstrap','w2cpay_rate_ingestor','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup','w2cpay_matcher'] LOOP
  IF pg_catalog.has_function_privilege(denied_role,'payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN RAISE EXCEPTION 'M29 V1 EXECUTE widened to %',denied_role;END IF;
 END LOOP;
 SELECT owner_role.rolname owner_name,language_name.lanname,q.prokind,q.proretset,q.prosecdef,q.proleakproof,q.proisstrict,
  q.provolatile,q.proparallel,q.pronargs,q.pronargdefaults,q.provariadic,q.proconfig,pg_catalog.pg_get_function_result(q.oid) result_type
 INTO STRICT proc_row FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=q.proowner
 JOIN pg_catalog.pg_language language_name ON language_name.oid=q.prolang WHERE q.oid='payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure;
 IF proc_row.owner_name<>'w2cpay_table_owner' OR proc_row.lanname<>'plpgsql' OR proc_row.prokind<>'f' OR NOT proc_row.proretset OR NOT proc_row.prosecdef OR proc_row.proleakproof OR proc_row.proisstrict
  OR proc_row.provolatile<>'v' OR proc_row.proparallel<>'u' OR proc_row.pronargs<>1 OR proc_row.pronargdefaults<>0 OR proc_row.provariadic<>0
  OR proc_row.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, payments, pg_temp']::text[]
  OR proc_row.result_type<>'TABLE(scanned bigint, matched bigint, partial bigint, paid bigint, reviewed bigint, skipped bigint)' THEN RAISE EXCEPTION 'M52 exact catalog contract drift: %',proc_row;END IF;
 FOREACH denied_role IN ARRAY ARRAY['public','w2cpay_reconciler','w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_auth','w2cpay_bootstrap','w2cpay_rate_ingestor','w2cpay_finality_attestor','w2cpay_readonly','w2cpay_backup','w2cpay_matcher'] LOOP
  IF pg_catalog.has_function_privilege(denied_role,'payments.process_finalized_tron_cumulative_matches_v2(integer)','EXECUTE') THEN RAISE EXCEPTION 'M52 EXECUTE widened to %',denied_role;END IF;
 END LOOP;
END $exact_contract$;

WITH protected_roles(role_name) AS (VALUES
 ('w2cpay_table_owner'::text),('w2cpay_state_owner'),('w2cpay_reconciler'),('w2cpay_api'),('w2cpay_worker'),('w2cpay_watcher'),
 ('w2cpay_auth'),('w2cpay_bootstrap'),('w2cpay_rate_ingestor'),('w2cpay_finality_attestor'),('w2cpay_readonly'),('w2cpay_backup'),('w2cpay_matcher')),
legacy(label,proc) AS (VALUES
 ('M29_V1'::text,'payments.process_paid_reconciliation_v1(integer)'::regprocedure),
 ('M52_STUB'::text,'payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure)),
documents AS (
 SELECT legacy.label,
  pg_catalog.jsonb_build_array(n.nspname,p.proname,language_name.lanname,p.prokind,p.proretset,p.pronargs,p.pronargdefaults,
   p.prorettype,p.proargtypes,p.proallargtypes,p.proargmodes,p.proargnames,p.provariadic,pg_catalog.pg_get_function_identity_arguments(p.oid),
   pg_catalog.pg_get_function_result(p.oid),owner_role.rolname,p.prosecdef,p.proleakproof,p.proisstrict,p.provolatile,p.proparallel,
   p.procost,p.prorows,p.proconfig,pg_catalog.pg_get_functiondef(p.oid))::text catalog_document,
  pg_catalog.jsonb_build_object(
   'function_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable)
    ORDER BY grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type) FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl
    JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee),
   'schema_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(schema_owner.rolname,grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type,acl.is_grantable)
    ORDER BY grantor_role.rolname,COALESCE(grantee.rolname,'PUBLIC'),acl.privilege_type) FROM pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) acl
    JOIN pg_catalog.pg_roles schema_owner ON schema_owner.oid=n.nspowner JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=acl.grantor
    LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=acl.grantee),
   'acl_roles',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(r.rolname,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolcreatedb,r.rolcreaterole,
    r.rolreplication,r.rolbypassrls,r.rolconnlimit,r.rolvaliduntil,r.rolconfig) ORDER BY r.rolname) FROM pg_catalog.pg_roles r
    WHERE r.rolname IN(SELECT protected_roles.role_name FROM protected_roles)),
   'membership_edges',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(member_role.rolname,granted_role.rolname,grantor_role.rolname,
    m.admin_option,m.inherit_option,m.set_option) ORDER BY member_role.rolname,granted_role.rolname,grantor_role.rolname),'[]'::jsonb)
    FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor
    WHERE member_role.rolname IN(SELECT protected_roles.role_name FROM protected_roles)
     OR granted_role.rolname IN(SELECT protected_roles.role_name FROM protected_roles)
     OR grantor_role.rolname IN(SELECT protected_roles.role_name FROM protected_roles))
  )::text acl_document
 FROM legacy JOIN pg_catalog.pg_proc p ON p.oid=legacy.proc JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=p.proowner JOIN pg_catalog.pg_language language_name ON language_name.oid=p.prolang)
SELECT label,pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(catalog_document,'UTF8')),'hex') AS catalog_sha256,
 pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(acl_document,'UTF8')),'hex') AS acl_sha256
FROM documents ORDER BY label;

-- Versioned, explicit closure reviewed from migrations 000029, 000034 and
-- the M45 containment trigger reached through infra.outbox_events.
-- Deliberately not derived from every object in any schema.
WITH manifest_function_names(name) AS (VALUES
 ('chain.conflict_witness_impacts_transaction_v1'),('chain.compute_finality_policy_snapshot_sha256_v1'),
 ('chain.assert_finality_policy_snapshot_v1'),('chain.capture_finality_policy_snapshot_v1'),('chain.reject_finality_policy_snapshot_mutation_v1'),
 ('chain.payment_fact_has_conflict_v1'),('chain.process_pending_finality_for_matcher_v1'),
 ('chain.guard_contained_paid_outbox_v1'),
 ('payments.assert_manual_review_case_alignment_v1'),('payments.guard_reconciled_manual_review_case_v1'),
 ('payments.compute_paid_reconciliation_fingerprint_v1'),('payments.build_paid_reconciliation_evidence_v1'),
 ('payments.recompute_paid_reconciliation_evidence_v1'),('payments.assert_paid_reconciliation_finding_v1'),
 ('payments.reject_paid_reconciliation_finding_mutation_v1'),('payments.guard_paid_reconciliation_history_v1'),
 ('payments.guard_paid_reconciliation_outbox_v1'),('payments.block_paid_reconciliation_auto_recovery_v1'),
 ('payments.invoice_has_current_paid_reconciliation_v1'),('payments.invoice_has_unrecorded_paid_reconciliation_v1'),
 ('payments.build_paid_reconciliation_history_v1'),('payments.build_paid_reconciliation_outbox_v1'),
 ('payments.assert_paid_reconciliation_invoice_v1'),('payments.process_paid_reconciliation_v1'),
 ('payments.assert_v28_invoice_funding_v1'),('payments.compute_finalized_exact_match_evidence_v1'),
 ('payments.process_finalized_tron_exact_matches_v1'),('payments.record_v28_exact_transition_facts_v1'),
 ('infra.uuid_v7'),
 ('fulfillment.sync_invoice_manual_review_v1'),('fulfillment.create_paid_hold_v1')
), manifest_relations(name) AS (VALUES
 ('chain.blockchain_transactions'),('chain.chain_assets'),('chain.chain_dual_discovery_batches'),
 ('chain.chain_dual_discovery_block_observations'),('chain.chain_dual_discovery_conflict_witnesses'),
 ('chain.chain_dual_discovery_event_decisions'),('chain.chain_finality_attestations'),
 ('chain.chain_finality_decision_policy_snapshots'),('chain.chain_finality_decisions'),('chain.chain_finality_policies'),
 ('chain.chain_activation_impacted_invoices_v1'),('chain.chain_activation_impact_assessments_v1'),
 ('payments.invoice_amount_reservations'),('payments.invoice_status_history'),('payments.invoices'),
 ('payments.manual_review_cases'),('payments.paid_reconciliation_scan_state'),('payments.payment_allocations'),
 ('payments.payment_intents'),('payments.payment_reconciliation_findings'),('infra.outbox_events'),('fulfillment.holds'),('audit.audit_logs')
), function_docs AS (
 SELECT n.nspname||'.'||p.proname object_name,
  pg_catalog.jsonb_build_array(pg_catalog.pg_get_function_identity_arguments(p.oid),r.rolname,l.lanname,p.prokind,p.prosecdef,
   p.proleakproof,p.proisstrict,p.provolatile,p.proparallel,p.procost,p.prorows,p.proconfig,
   pg_catalog.pg_get_function_result(p.oid),pg_catalog.pg_get_functiondef(p.oid),
   (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type,x.is_grantable)
    ORDER BY grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type)
    FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) x
    JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee)) doc
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_roles r ON r.oid=p.proowner JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 JOIN manifest_function_names m ON m.name=n.nspname||'.'||p.proname
), relation_docs AS (
 SELECT n.nspname||'.'||c.relname object_name,
  pg_catalog.jsonb_build_object('kind',c.relkind,'owner',owner_role.rolname,'rls',c.relrowsecurity,'force_rls',c.relforcerowsecurity,
   'acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type,x.is_grantable)
    ORDER BY grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type) FROM pg_catalog.aclexplode(COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) x
    JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee),
   'columns',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(a.attnum,a.attname,a.atttypid::regtype::text,a.attnotnull,
      pg_catalog.pg_get_expr(d.adbin,d.adrelid),a.attacl) ORDER BY a.attnum) FROM pg_catalog.pg_attribute a
      LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
   'constraints',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(x.conname,x.contype,x.convalidated,pg_catalog.pg_get_constraintdef(x.oid,true)) ORDER BY x.conname)
      FROM pg_catalog.pg_constraint x WHERE x.conrelid=c.oid),
   'indexes',(SELECT pg_catalog.jsonb_agg(pg_catalog.pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid::regclass::text) FROM pg_catalog.pg_index i WHERE i.indrelid=c.oid),
   'triggers',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(t.tgname,t.tgenabled,owner_role2.rolname,
      pg_catalog.pg_get_triggerdef(t.oid,true),pg_catalog.pg_get_functiondef(p2.oid)) ORDER BY t.tgname)
      FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p2 ON p2.oid=t.tgfoid JOIN pg_catalog.pg_roles owner_role2 ON owner_role2.oid=p2.proowner
      WHERE t.tgrelid=c.oid AND NOT t.tgisinternal),
   'policies',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(pol.polname,pol.polcmd,pol.polpermissive,pol.polroles,
      pg_catalog.pg_get_expr(pol.polqual,pol.polrelid),pg_catalog.pg_get_expr(pol.polwithcheck,pol.polrelid)) ORDER BY pol.polname)
      FROM pg_catalog.pg_policy pol WHERE pol.polrelid=c.oid)) doc
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=c.relowner
 JOIN manifest_relations m ON m.name=n.nspname||'.'||c.relname
), extension_doc AS (
 SELECT pg_catalog.jsonb_build_object('name',e.extname,'version',e.extversion,'owner',r.rolname,'relocatable',e.extrelocatable,
  'schema',n.nspname,'config',e.extconfig,'condition',e.extcondition,
  'crypto_functions',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(p.proname,
    pg_catalog.pg_get_function_identity_arguments(p.oid),owner_role.rolname,p.proacl,pg_catalog.pg_get_functiondef(p.oid))
    ORDER BY p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid)) FROM pg_catalog.pg_depend d
    JOIN pg_catalog.pg_proc p ON p.oid=d.objid AND d.classid='pg_catalog.pg_proc'::regclass
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=p.proowner
    WHERE d.refclassid='pg_catalog.pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
      AND p.proname IN('digest','gen_random_bytes'))) doc
 FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_roles r ON r.oid=e.extowner JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
 WHERE e.extname='pgcrypto'
), manifest_doc AS (
 SELECT pg_catalog.jsonb_build_object('manifest_version','schema54-m29-m34-explicit-v1',
  'functions',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(object_name,doc) ORDER BY object_name,doc::text) FROM function_docs),
  'relations',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(object_name,doc) ORDER BY object_name) FROM relation_docs),
  'pgcrypto',(SELECT doc FROM extension_doc))::text doc
), counts AS (SELECT (SELECT count(*) FROM manifest_function_names) expected_functions,(SELECT count(*) FROM function_docs) actual_functions,
 (SELECT count(*) FROM manifest_relations) expected_relations,(SELECT count(*) FROM relation_docs) actual_relations)
SELECT 'M29_M34_EXPLICIT_V1' label,
 CASE WHEN expected_functions=actual_functions AND expected_relations=actual_relations
 THEN pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(doc,'UTF8')),'hex')
 ELSE (1/(expected_functions-actual_functions+expected_relations-actual_relations))::text END AS catalog_sha256
FROM manifest_doc CROSS JOIN counts;

WITH RECURSIVE protected(role_name) AS (VALUES
 ('w2cpay_table_owner'::text),('w2cpay_state_owner'),('w2cpay_reconciler'),('w2cpay_api'),('w2cpay_worker'),('w2cpay_watcher'),
 ('w2cpay_auth'),('w2cpay_bootstrap'),('w2cpay_rate_ingestor'),('w2cpay_finality_attestor'),('w2cpay_readonly'),('w2cpay_backup'),('w2cpay_matcher')),
role_closure(oid) AS (
 SELECT r.oid FROM pg_catalog.pg_roles r JOIN protected p ON p.role_name=r.rolname
 UNION
 SELECT CASE WHEN m.member=rc.oid THEN m.roleid ELSE m.member END
 FROM role_closure rc JOIN pg_catalog.pg_auth_members m ON m.member=rc.oid OR m.roleid=rc.oid
), auth_doc AS (
 SELECT pg_catalog.jsonb_build_object(
  'manifest_version','schema54-auth-closure-v1',
  'roles',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(r.rolname,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolcreatedb,
    r.rolcreaterole,r.rolreplication,r.rolbypassrls,r.rolconnlimit,r.rolvaliduntil,r.rolconfig) ORDER BY r.rolname)
    FROM pg_catalog.pg_roles r JOIN role_closure rc ON rc.oid=r.oid),
  'membership_edges',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(member_role.rolname,granted_role.rolname,
    grantor_role.rolname,m.admin_option,m.inherit_option,m.set_option) ORDER BY member_role.rolname,granted_role.rolname,grantor_role.rolname),'[]'::jsonb)
    FROM pg_catalog.pg_auth_members m JOIN role_closure member_closure ON member_closure.oid=m.member
    JOIN role_closure granted_closure ON granted_closure.oid=m.roleid JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
    JOIN pg_catalog.pg_roles granted_role ON granted_role.oid=m.roleid JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor),
  'db_role_setting',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(COALESCE(r.rolname,'ALL'),COALESCE(d.datname,'ALL'),s.setconfig)
    ORDER BY COALESCE(r.rolname,'ALL'),COALESCE(d.datname,'ALL')),'[]'::jsonb) FROM pg_catalog.pg_db_role_setting s
    LEFT JOIN pg_catalog.pg_roles r ON r.oid=s.setrole LEFT JOIN pg_catalog.pg_database d ON d.oid=s.setdatabase
    WHERE s.setrole=0 OR s.setrole IN(SELECT oid FROM role_closure)),
  'database_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array('CURRENT_DATABASE',owner_role.rolname,grantor.rolname,
    COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type,x.is_grantable) ORDER BY grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type)
    FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.datdba,
    LATERAL pg_catalog.aclexplode(COALESCE(d.datacl,pg_catalog.acldefault('d',d.datdba))) x
    JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee
    WHERE d.datname=pg_catalog.current_database()),
  'schema_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,owner_role.rolname,grantor.rolname,
    COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type,x.is_grantable) ORDER BY n.nspname,grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type)
    FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=n.nspowner,
    LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) x
    JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee
    WHERE n.nspname IN('chain','payments','infra','fulfillment')),
  'default_acl',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(owner_role.rolname,COALESCE(n.nspname,'ALL'),d.defaclobjtype,
    grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type,x.is_grantable)
    ORDER BY owner_role.rolname,COALESCE(n.nspname,'ALL'),d.defaclobjtype,grantor.rolname,COALESCE(grantee.rolname,'PUBLIC'),x.privilege_type),'[]'::jsonb)
    FROM pg_catalog.pg_default_acl d JOIN role_closure rc ON rc.oid=d.defaclrole JOIN pg_catalog.pg_roles owner_role ON owner_role.oid=d.defaclrole
    LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace,LATERAL pg_catalog.aclexplode(d.defaclacl) x
    JOIN pg_catalog.pg_roles grantor ON grantor.oid=x.grantor LEFT JOIN pg_catalog.pg_roles grantee ON grantee.oid=x.grantee)
 )::text doc)
SELECT 'AUTH_CLOSURE_V1' label,pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(doc,'UTF8')),'hex') acl_sha256 FROM auth_doc;
ROLLBACK;
\echo 'SQL086 Schema54 M29 V1/M52 canonical legacy manifest: PASS'
