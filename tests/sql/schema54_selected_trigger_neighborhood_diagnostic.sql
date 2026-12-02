-- Standalone, read-only diagnostic for the selected Schema54 trigger
-- neighborhood. This file does not approve evidence and cannot activate a
-- schema. It is intentionally not a numbered test or migration.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL TimeZone = 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';
SET LOCAL client_encoding = 'UTF8';
SET LOCAL standard_conforming_strings = on;
SET LOCAL extra_float_digits = 3;

WITH expected_triggers(relation_name, trigger_name, function_identity) AS (VALUES
 ('infra.outbox_events'::text,'contained_paid_outbox_fence'::text,'chain.guard_contained_paid_outbox_v1()'::text),
 ('infra.outbox_events','contained_paid_outbox_no_truncate','chain.guard_contained_paid_outbox_v1()'),
 ('infra.outbox_events','trg_guard_paid_reconciliation_outbox','payments.guard_paid_reconciliation_outbox_v1()'),
 ('infra.outbox_events','trg_guard_paid_reconciliation_outbox_truncate','payments.guard_paid_reconciliation_outbox_v1()'),
 ('payments.invoices','ct_assert_invoice_review_case_alignment','payments.assert_manual_review_case_alignment_v1()'),
 ('payments.invoices','ct_assert_paid_reconciliation_invoice','payments.assert_paid_reconciliation_invoice_v1()'),
 ('payments.invoices','ct_assert_v28_invoice_funding','payments.assert_v28_invoice_funding_v1()'),
 ('payments.invoices','ct_invoices_transition_complete','payments.assert_invoice_transition_complete()'),
 ('payments.invoices','trg_block_paid_reconciliation_auto_recovery','payments.block_paid_reconciliation_auto_recovery_v1()'),
 ('payments.invoices','trg_invoice_create_fulfillment_hold','fulfillment.create_paid_hold_v1()'),
 ('payments.invoices','trg_invoice_sync_fulfillment_manual_review','fulfillment.sync_invoice_manual_review_v1()'),
 ('payments.invoices','trg_invoices_guard_protected_update','payments.guard_invoice_protected_update()'),
 ('payments.manual_review_cases','ct_assert_manual_review_case_alignment','payments.assert_manual_review_case_alignment_v1()'),
 ('payments.manual_review_cases','trg_guard_reconciled_manual_review_case','payments.guard_reconciled_manual_review_case_v1()'),
 ('payments.payment_reconciliation_findings','trg_assert_paid_reconciliation_finding','payments.assert_paid_reconciliation_finding_v1()'),
 ('payments.payment_reconciliation_findings','trg_reject_paid_reconciliation_finding_mutation','payments.reject_paid_reconciliation_finding_mutation_v1()'),
 ('payments.payment_reconciliation_findings','trg_reject_paid_reconciliation_finding_truncate','payments.reject_paid_reconciliation_finding_mutation_v1()')
), selected_relations(relation_name) AS (
 SELECT DISTINCT e.relation_name FROM expected_triggers e
), catalog_triggers AS (
 SELECT n.nspname||'.'||c.relname AS relation_name,
  t.tgname AS trigger_name,
  t.tgenabled::text AS tgenabled,
  pn.nspname||'.'||p.proname||'('||pg_catalog.pg_get_function_identity_arguments(p.oid)||')' AS function_identity
 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN selected_relations s ON s.relation_name=n.nspname||'.'||c.relname
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
 WHERE NOT t.tgisinternal
), missing_rows AS (
 SELECT e.relation_name,e.trigger_name,
  COALESCE(c.tgenabled,'MISSING') AS tgenabled,
  COALESCE(c.function_identity,'MISSING') AS function_identity
 FROM expected_triggers e
 LEFT JOIN catalog_triggers c
  ON c.relation_name=e.relation_name AND c.trigger_name=e.trigger_name
 WHERE c.trigger_name IS NULL OR c.tgenabled<>'O' OR c.function_identity<>e.function_identity
), extra_rows AS (
 SELECT c.relation_name,c.trigger_name,c.tgenabled,c.function_identity
 FROM catalog_triggers c
 WHERE NOT EXISTS (
  SELECT 1 FROM expected_triggers e
  WHERE e.relation_name=c.relation_name AND e.trigger_name=c.trigger_name
 )
), summary AS (
 SELECT
  (SELECT pg_catalog.count(*) FROM expected_triggers) AS expected_count,
  (SELECT pg_catalog.count(*)
   FROM expected_triggers e
   JOIN catalog_triggers c
    ON c.relation_name=e.relation_name AND c.trigger_name=e.trigger_name
   WHERE c.tgenabled='O' AND c.function_identity=e.function_identity) AS matched_count,
  (SELECT COALESCE(pg_catalog.jsonb_agg(
    pg_catalog.jsonb_build_object(
     'relation',m.relation_name,
     'name',m.trigger_name,
     'tgenabled',m.tgenabled,
     'function_identity',m.function_identity
    ) ORDER BY m.relation_name COLLATE "C",m.trigger_name COLLATE "C",
      m.tgenabled COLLATE "C",m.function_identity COLLATE "C"
   ),'[]'::jsonb) FROM missing_rows m) AS missing,
  (SELECT COALESCE(pg_catalog.jsonb_agg(
    pg_catalog.jsonb_build_object(
     'relation',x.relation_name,
     'name',x.trigger_name,
     'tgenabled',x.tgenabled,
     'function_identity',x.function_identity
    ) ORDER BY x.relation_name COLLATE "C",x.trigger_name COLLATE "C",
      x.tgenabled COLLATE "C",x.function_identity COLLATE "C"
   ),'[]'::jsonb) FROM extra_rows x) AS extra
), boundary AS (
 SELECT pg_catalog.current_setting('server_version_num')::bigint AS server_version_num,
  sm.version::bigint AS schema_version,
  sm.dirty AS schema_dirty,
  pg_catalog.pg_is_in_recovery() AS in_recovery
 FROM public.schema_migrations sm
)
SELECT pg_catalog.jsonb_build_object(
 'transport','schema54_selected_trigger_neighborhood_diagnostic_v1',
 'server_version_num',b.server_version_num,
 'schema_version',b.schema_version,
 'schema_dirty',b.schema_dirty,
 'in_recovery',b.in_recovery,
 'expected_count',s.expected_count,
 'matched_count',s.matched_count,
 'missing',s.missing,
 'extra',s.extra
)::text
FROM boundary b CROSS JOIN summary s;
ROLLBACK;
