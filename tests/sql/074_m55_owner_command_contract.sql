\set ON_ERROR_STOP on
-- Schema-54 read-only blocker fixture. PASS means M55 correctly remains BLOCKED.
BEGIN READ ONLY;
DO $contract$
DECLARE sync_def text;stub_def text;
BEGIN
 IF (SELECT count(*) FROM infra.restore_manifest_v2_domains)<>34 THEN
  RAISE EXCEPTION 'SQL074 requires clean schema54 restore domains';END IF;
 SELECT pg_get_functiondef('fulfillment.sync_invoice_manual_review_v1()'::regprocedure) INTO sync_def;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='payments.invoices'::regclass
   AND tgname='trg_invoice_sync_fulfillment_manual_review' AND NOT tgisinternal)
  OR sync_def NOT LIKE '%state IN(''HOLD_PENDING'',''ACKNOWLEDGED'')%'
 THEN RAISE EXCEPTION 'expected M34 blocker is absent or drifted; review contract';END IF;
 IF to_regprocedure('payments.process_m55_containment_owner_v1(integer)') IS NOT NULL THEN
  RAISE EXCEPTION 'unreviewed M55 owner command unexpectedly exists';END IF;
 SELECT pg_get_functiondef('payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure) INTO stub_def;
 IF stub_def NOT LIKE '%ERRCODE=''55000''%' THEN RAISE EXCEPTION 'M52 matcher stub activated';END IF;
 IF has_function_privilege('w2cpay_worker','payments.process_finalized_tron_cumulative_matches_v2(integer)','EXECUTE')
  OR has_function_privilege('w2cpay_watcher','payments.process_finalized_tron_cumulative_matches_v2(integer)','EXECUTE') THEN
  RAISE EXCEPTION 'disabled matcher gained runtime EXECUTE';END IF;
END $contract$;
ROLLBACK;
\echo 'SQL074 schema54 M55 owner-command prerequisites remain BLOCKED: PASS'
