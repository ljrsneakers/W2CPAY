\set ON_ERROR_STOP on
-- Schema-54 read-only absence baseline. PASS does not authorize V2 creation.
BEGIN READ ONLY;
DO $baseline$
DECLARE p record;stub text;role_name text;
BEGIN
 IF to_regprocedure('payments.process_paid_reconciliation_v2(integer)') IS NOT NULL THEN
  RAISE EXCEPTION 'rejected integer-only M29 V2 function exists in schema54';END IF;
 IF to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed request-bound M29 V2 function exists in schema54';END IF;
 IF to_regprocedure('payments.lock_paid_reconciliation_request_v2(uuid)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed M29 V2 resolver lock helper exists in schema54';END IF;
 IF to_regprocedure('payments.paid_reconciliation_request_key_v2(uuid)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed M29 V2 advisory key helper exists in schema54';END IF;
 IF to_regprocedure('payments.resolve_paid_reconciliation_v2(uuid)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed M29 V2 resolver exists in schema54';END IF;
 IF to_regclass('payments.paid_reconciliation_invocations_v2') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed M29 V2 invocation ledger exists in schema54';END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='w2cpay_m55_reconciler') THEN
  RAISE EXCEPTION 'unreviewed M29 V2 capability exists in schema54';END IF;

 SELECT proowner::regrole::text owner_name,prosecdef,provolatile,proparallel,
  pg_get_function_result(oid) result_type INTO STRICT p FROM pg_proc
 WHERE oid='payments.process_paid_reconciliation_v1(integer)'::regprocedure;
 IF p.owner_name<>'w2cpay_state_owner' OR NOT p.prosecdef OR p.provolatile<>'v'
  OR p.proparallel<>'u' OR p.result_type<>
   'TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)' THEN
  RAISE EXCEPTION 'M29 V1 ABI changed';END IF;
 IF NOT has_function_privilege('w2cpay_reconciler','payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN
  RAISE EXCEPTION 'M29 V1 reconciler ACL changed';END IF;
 FOREACH role_name IN ARRAY ARRAY['w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_matcher'] LOOP
  IF has_function_privilege(role_name,'payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN
   RAISE EXCEPTION 'M29 V1 legacy ACL widened to %',role_name;END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM pg_proc x CROSS JOIN LATERAL aclexplode(x.proacl) a
  WHERE x.oid='payments.process_paid_reconciliation_v1(integer)'::regprocedure
   AND a.grantee=0 AND a.privilege_type='EXECUTE') THEN
  RAISE EXCEPTION 'M29 V1 PUBLIC EXECUTE restored';END IF;

 stub:=pg_get_functiondef('payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure);
 IF stub NOT LIKE '%ERRCODE=''55000''%' THEN RAISE EXCEPTION 'M52 stub activated';END IF;
 FOREACH role_name IN ARRAY ARRAY['w2cpay_reconciler','w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_matcher'] LOOP
  IF has_function_privilege(role_name,'payments.process_finalized_tron_cumulative_matches_v2(integer)','EXECUTE') THEN
   RAISE EXCEPTION 'M52 stub EXECUTE widened to %',role_name;END IF;
 END LOOP;
END $baseline$;
ROLLBACK;
\echo 'SQL077 Schema54 M29 V2 role/function absence, V1 ABI and M52 stub baseline: PASS'
