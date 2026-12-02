\set ON_ERROR_STOP on
-- Schema-54 read-only ABI baseline. PASS freezes facts; it does not accept M55.
BEGIN READ ONLY;
DO $abi$
DECLARE p record;d text;stub text;
BEGIN
 SELECT proowner::regrole::text owner_name,prosecdef,provolatile,proparallel,
  pg_get_function_result(oid) result_type
 INTO STRICT p FROM pg_proc
 WHERE oid='payments.process_paid_reconciliation_v1(integer)'::regprocedure;
 IF p.owner_name<>'w2cpay_state_owner' OR NOT p.prosecdef OR p.provolatile<>'v'
  OR p.proparallel<>'u' OR p.result_type<>
  'TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)' THEN
  RAISE EXCEPTION 'M29 ABI/catalog baseline drift';END IF;
 IF NOT has_function_privilege('w2cpay_reconciler','payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN
  RAISE EXCEPTION 'M29 reconciler ABI grant absent';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc x CROSS JOIN LATERAL aclexplode(x.proacl) a
  WHERE x.oid='payments.process_paid_reconciliation_v1(integer)'::regprocedure
   AND a.grantee=0 AND a.privilege_type='EXECUTE') THEN
  RAISE EXCEPTION 'M29 ABI PUBLIC EXECUTE boundary drift';END IF;
 FOREACH d IN ARRAY ARRAY['w2cpay_api','w2cpay_worker','w2cpay_watcher','w2cpay_matcher'] LOOP
  IF has_function_privilege(d,'payments.process_paid_reconciliation_v1(integer)','EXECUTE') THEN
   RAISE EXCEPTION 'M29 ABI EXECUTE boundary drift for %',d;END IF;
 END LOOP;
 d:=pg_get_functiondef('payments.process_paid_reconciliation_v1(integer)'::regprocedure);
 IF d NOT LIKE '%transaction_isolation'') <>%read committed%'
  OR d NOT LIKE '%build_paid_reconciliation_history_v1%'
  OR d NOT LIKE '%build_paid_reconciliation_outbox_v1%' THEN
  RAISE EXCEPTION 'M29 isolation/builder baseline drift';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='payments.invoices'::regclass
  AND tgname='trg_invoice_sync_fulfillment_manual_review' AND NOT tgisinternal) THEN
  RAISE EXCEPTION 'expected M34 writer blocker absent';END IF;
 IF to_regprocedure('payments.process_m29_reconciliation_bundle_rc_v2(integer)') IS NOT NULL
  OR to_regprocedure('payments.process_m55_containment_owner_v1(integer)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed replacement entry unexpectedly exists';END IF;
 stub:=pg_get_functiondef('payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure);
 IF stub NOT LIKE '%ERRCODE=''55000''%' THEN RAISE EXCEPTION 'M52 stub activated';END IF;
END $abi$;
ROLLBACK;
\echo 'SQL076 Schema54 M29 ABI and ACL baseline: PASS (M55 remains BLOCKED)'
