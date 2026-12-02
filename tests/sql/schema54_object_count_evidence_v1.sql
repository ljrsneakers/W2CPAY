-- Non-numbered, test-only catalog evidence query. This is not a migration and
-- cannot approve or activate Schema54. It must run on a primary PostgreSQL
-- 16.14 database at exact clean schema version 54.
-- inventory_scope=selected_security_critical_75 identity_neighborhood_only=true full_schema_closure=false
-- The missing/extra sets below are relative only to the explicit identities
-- and identity neighborhoods enumerated by this query, not the whole schema.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL TimeZone='UTC';
SET LOCAL DateStyle='ISO, YMD';
SET LOCAL client_encoding='UTF8';
SET LOCAL standard_conforming_strings=on;
SET LOCAL extra_float_digits=3;

WITH expected_functions(signature,result_type,owner_name) AS (VALUES
('chain.assert_finality_policy_snapshot_v1()','trigger','w2cpay_state_owner'),
('chain.capture_finality_policy_snapshot_v1()','trigger','w2cpay_state_owner'),
('chain.compute_finality_policy_snapshot_sha256_v1(uuid,uuid,uuid,integer,smallint,integer,character varying,timestamp with time zone)','bytea','w2cpay_state_owner'),
('chain.conflict_witness_impacts_transaction_v1(uuid,uuid)','boolean','w2cpay_state_owner'),
('chain.guard_contained_paid_outbox_v1()','trigger','w2cpay_table_owner'),
('chain.payment_fact_has_conflict_v1(uuid,uuid,uuid)','boolean','w2cpay_state_owner'),
('chain.process_pending_finality_for_matcher_v1(integer)','TABLE(evaluated bigint, satisfied bigint, pending bigint, conflict bigint)','w2cpay_state_owner'),
('chain.reject_finality_policy_snapshot_mutation_v1()','trigger','w2cpay_state_owner'),
('fulfillment.create_paid_hold_v1()','trigger','w2cpay_table_owner'),
('fulfillment.sync_invoice_manual_review_v1()','trigger','w2cpay_table_owner'),
('infra.uuid_v7()','uuid','w2cpay_table_owner'),
('payments.assert_manual_review_case_alignment_v1()','trigger','w2cpay_state_owner'),
('payments.assert_paid_reconciliation_finding_v1()','trigger','w2cpay_state_owner'),
('payments.assert_paid_reconciliation_invoice_v1()','trigger','w2cpay_state_owner'),
('payments.assert_v28_invoice_funding_v1()','trigger','w2cpay_state_owner'),
('payments.block_paid_reconciliation_auto_recovery_v1()','trigger','w2cpay_state_owner'),
('payments.build_paid_reconciliation_evidence_v1(uuid,uuid,uuid,character varying,uuid,uuid,uuid,uuid,character varying,bigint,bigint,timestamp with time zone,character varying,numeric,numeric,numeric,numeric,timestamp with time zone,timestamp with time zone,uuid,bigint,character varying,integer,timestamp with time zone,uuid,timestamp with time zone,character varying,timestamp with time zone,timestamp with time zone,boolean)','jsonb','w2cpay_state_owner'),
('payments.build_paid_reconciliation_history_v1(uuid)','jsonb','w2cpay_state_owner'),
('payments.build_paid_reconciliation_outbox_v1(uuid)','jsonb','w2cpay_state_owner'),
('payments.compute_finalized_exact_match_evidence_v1(uuid,uuid,uuid,uuid,uuid,uuid)','bytea','w2cpay_state_owner'),
('payments.compute_paid_reconciliation_fingerprint_v1(uuid,character varying,uuid,uuid,uuid,uuid)','bytea','w2cpay_state_owner'),
('payments.guard_paid_reconciliation_history_v1()','trigger','w2cpay_state_owner'),
('payments.guard_paid_reconciliation_outbox_v1()','trigger','w2cpay_state_owner'),
('payments.guard_reconciled_manual_review_case_v1()','trigger','w2cpay_state_owner'),
('payments.invoice_has_current_paid_reconciliation_v1(uuid,bigint)','boolean','w2cpay_state_owner'),
('payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid)','boolean','w2cpay_state_owner'),
('payments.process_finalized_tron_exact_matches_v1(integer)','TABLE(scanned bigint, matched bigint, skipped bigint)','w2cpay_state_owner'),
('payments.process_paid_reconciliation_v1(integer)','TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)','w2cpay_state_owner'),
('payments.recompute_paid_reconciliation_evidence_v1(uuid)','jsonb','w2cpay_state_owner'),
('payments.record_v28_exact_transition_facts_v1(uuid,character varying,uuid,uuid,character varying,character varying)','void','w2cpay_state_owner'),
('payments.reject_paid_reconciliation_finding_mutation_v1()','trigger','w2cpay_state_owner')
),
expected_relations(qualified_name,relation_kind,owner_name) AS (VALUES
('audit.audit_logs','r','w2cpay_table_owner'),
('chain.blockchain_transactions','r','w2cpay_table_owner'),
('chain.chain_activation_impact_assessments_v1','r','w2cpay_table_owner'),
('chain.chain_activation_impacted_invoices_v1','r','w2cpay_table_owner'),
('chain.chain_assets','r','w2cpay_table_owner'),
('chain.chain_dual_discovery_batches','r','w2cpay_table_owner'),
('chain.chain_dual_discovery_block_observations','r','w2cpay_table_owner'),
('chain.chain_dual_discovery_conflict_witnesses','r','w2cpay_table_owner'),
('chain.chain_dual_discovery_event_decisions','r','w2cpay_table_owner'),
('chain.chain_finality_attestations','r','w2cpay_table_owner'),
('chain.chain_finality_decision_policy_snapshots','r','w2cpay_table_owner'),
('chain.chain_finality_decisions','r','w2cpay_table_owner'),
('chain.chain_finality_policies','r','w2cpay_table_owner'),
('fulfillment.holds','r','w2cpay_table_owner'),
('infra.outbox_events','r','w2cpay_table_owner'),
('payments.invoice_amount_reservations','r','w2cpay_table_owner'),
('payments.invoice_status_history','r','w2cpay_table_owner'),
('payments.invoices','r','w2cpay_table_owner'),
('payments.manual_review_cases','r','w2cpay_table_owner'),
('payments.paid_reconciliation_scan_state','r','w2cpay_table_owner'),
('payments.payment_allocations','r','w2cpay_table_owner'),
('payments.payment_intents','r','w2cpay_table_owner'),
('payments.payment_reconciliation_findings','r','w2cpay_table_owner')
),
expected_triggers(relation_name,trigger_name,function_signature) AS (VALUES
('infra.outbox_events','contained_paid_outbox_fence','chain.guard_contained_paid_outbox_v1()'),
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
),
-- Ambient-required triggers close only the four-tuple identity neighborhood.
-- They do not join the selected 75-member evidence document; timing, events,
-- level and WHEN remain outside this explicitly non-full-schema boundary.
ambient_required_triggers(relation_name,trigger_name,function_signature,expected_tgenabled) AS (VALUES
('infra.outbox_events','runtime_disposition_fence','infra.guard_money_path_disposition_v1()','O'),
('infra.outbox_events','runtime_disposition_truncate_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.invoices','runtime_disposition_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.invoices','runtime_disposition_truncate_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.invoices','trg_invoices_guard_insert','payments.guard_invoice_insert()','O'),
('payments.invoices','trg_invoices_initialize_aggregate','payments.initialize_invoice_aggregate()','O'),
('payments.manual_review_cases','runtime_disposition_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.manual_review_cases','runtime_disposition_truncate_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.payment_reconciliation_findings','runtime_disposition_fence','infra.guard_money_path_disposition_v1()','O'),
('payments.payment_reconciliation_findings','runtime_disposition_truncate_fence','infra.guard_money_path_disposition_v1()','O')
),
required_triggers(relation_name,trigger_name,function_signature,expected_tgenabled) AS (
 SELECT relation_name,trigger_name,function_signature,'O'::text FROM expected_triggers
 UNION ALL
 SELECT relation_name,trigger_name,function_signature,expected_tgenabled FROM ambient_required_triggers
),
actual_functions AS (
 SELECT e.*,p.oid,pg_get_function_result(p.oid) AS actual_result,r.rolname AS actual_owner,
  'F|'||e.signature||'|result='||pg_get_function_result(p.oid)||'|owner='||r.rolname||
  '|defsha='||encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex') AS member
 FROM expected_functions e
 LEFT JOIN pg_proc p ON p.oid=to_regprocedure(e.signature)
 LEFT JOIN pg_roles r ON r.oid=p.proowner
),
extra_functions AS (
 SELECT n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' AS identity
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE EXISTS(SELECT 1 FROM expected_functions e WHERE split_part(e.signature,'(',1)=n.nspname||'.'||p.proname)
   AND NOT EXISTS(SELECT 1 FROM expected_functions e WHERE to_regprocedure(e.signature)=p.oid)
),
actual_relations AS (
 SELECT e.*,c.oid,c.relkind AS actual_kind,r.rolname AS actual_owner,
  'R|'||e.qualified_name||'|kind='||c.relkind::text||'|owner='||r.rolname AS member
 FROM expected_relations e
 LEFT JOIN pg_class c ON c.oid=to_regclass(e.qualified_name)
 LEFT JOIN pg_roles r ON r.oid=c.relowner
),
extra_relations AS (
 SELECT n.nspname||'.'||c.relname AS identity
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN('audit','chain','fulfillment','infra','payments')
   AND c.relname IN(SELECT split_part(qualified_name,'.',2) FROM expected_relations)
   AND NOT EXISTS(SELECT 1 FROM expected_relations e WHERE e.qualified_name=n.nspname||'.'||c.relname)
),
actual_triggers AS (
 SELECT e.*,t.oid,p.oid AS function_oid,t.tgenabled,
  'T|'||e.relation_name||'|'||e.trigger_name||'|function='||pn.nspname||'.'||p.proname||
  '('||pg_get_function_identity_arguments(p.oid)||')|enabled='||t.tgenabled::text||
  '|defsha='||encode(sha256(convert_to(pg_get_triggerdef(t.oid,true),'UTF8')),'hex') AS member
 FROM expected_triggers e
 LEFT JOIN pg_class c ON c.oid=to_regclass(e.relation_name)
 LEFT JOIN pg_trigger t ON t.tgrelid=c.oid AND t.tgname=e.trigger_name AND NOT t.tgisinternal
 LEFT JOIN pg_proc p ON p.oid=t.tgfoid
 LEFT JOIN pg_namespace pn ON pn.oid=p.pronamespace
),
catalog_neighborhood_triggers AS (
 SELECT n.nspname||'.'||c.relname AS relation_name,t.tgname AS trigger_name,
  t.oid AS trigger_oid,t.tgenabled::text AS actual_tgenabled,
  pn.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' AS actual_function_signature
 FROM pg_trigger t
 JOIN pg_class c ON c.oid=t.tgrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_proc p ON p.oid=t.tgfoid
 JOIN pg_namespace pn ON pn.oid=p.pronamespace
 WHERE NOT t.tgisinternal
   AND n.nspname||'.'||c.relname IN(SELECT relation_name FROM required_triggers)
),
actual_required_triggers AS (
 SELECT r.*,c.trigger_name AS actual_trigger_name,c.actual_tgenabled,c.actual_function_signature
 FROM required_triggers r
 LEFT JOIN catalog_neighborhood_triggers c
  ON c.relation_name=r.relation_name AND c.trigger_name=r.trigger_name
),
extra_triggers AS (
 SELECT c.relation_name||'.'||c.trigger_name AS identity
 FROM catalog_neighborhood_triggers c
 WHERE NOT EXISTS(
  SELECT 1 FROM required_triggers r
  WHERE r.relation_name=c.relation_name AND r.trigger_name=c.trigger_name
 )
),
actual_extension AS (
 SELECT e.oid,e.extversion,r.rolname AS owner_name,n.nspname AS schema_name,
  'E|pgcrypto|version='||e.extversion||'|owner='||r.rolname||'|schema='||n.nspname AS member
 FROM pg_extension e JOIN pg_roles r ON r.oid=e.extowner JOIN pg_namespace n ON n.oid=e.extnamespace
 WHERE e.extname='pgcrypto'
),
actual_overloads AS (
 SELECT p.oid,n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' AS identity,
  'O|'||n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')|extension=pgcrypto' AS member
 FROM actual_extension e
 JOIN pg_depend d ON d.refclassid='pg_extension'::regclass AND d.refobjid=e.oid AND d.deptype='e'
 JOIN pg_proc p ON p.oid=d.objid AND d.classid='pg_proc'::regclass
 JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE p.proname IN('digest','gen_random_bytes')
),
members AS (
 SELECT member FROM actual_functions WHERE oid IS NOT NULL
 UNION ALL SELECT member FROM actual_relations WHERE oid IS NOT NULL
 UNION ALL SELECT member FROM actual_triggers WHERE oid IS NOT NULL
 UNION ALL SELECT member FROM actual_extension
 UNION ALL SELECT member FROM actual_overloads
  WHERE identity IN('public.digest(bytea, text)','public.digest(text, text)','public.gen_random_bytes(integer)')
),
facts AS (
 SELECT current_setting('server_version_num')::int AS server_version_num,
  (SELECT version FROM public.schema_migrations) AS schema_version,
  (SELECT dirty FROM public.schema_migrations) AS schema_dirty,
  (SELECT count(*) FROM actual_functions WHERE oid IS NOT NULL AND actual_result=result_type AND actual_owner=owner_name) AS function_count,
  (SELECT count(*) FROM actual_relations WHERE oid IS NOT NULL AND actual_kind::text=relation_kind AND actual_owner=owner_name) AS relation_count,
  (SELECT count(*) FROM actual_triggers WHERE oid IS NOT NULL AND function_oid=to_regprocedure(function_signature) AND tgenabled='O') AS trigger_count,
  (SELECT count(*) FROM expected_triggers) AS evidence_trigger_expected_count,
  (SELECT count(*) FROM ambient_required_triggers) AS ambient_trigger_expected_count,
  (SELECT count(*) FROM required_triggers) AS required_trigger_expected_count,
  (SELECT count(*) FROM(SELECT relation_name,trigger_name FROM required_triggers GROUP BY relation_name,trigger_name) u) AS required_trigger_unique_key_count,
  (SELECT count(*) FROM actual_extension WHERE extversion='1.3' AND owner_name='postgres' AND schema_name='public') AS extension_count,
  (SELECT count(*) FROM actual_overloads WHERE identity IN('public.digest(bytea, text)','public.digest(text, text)','public.gen_random_bytes(integer)')) AS overload_count,
  (SELECT coalesce(jsonb_agg(signature ORDER BY signature),'[]'::jsonb) FROM actual_functions WHERE oid IS NULL OR actual_result<>result_type OR actual_owner<>owner_name) AS function_missing,
  (SELECT coalesce(jsonb_agg(identity ORDER BY identity),'[]'::jsonb) FROM extra_functions) AS function_extra,
  (SELECT coalesce(jsonb_agg(qualified_name ORDER BY qualified_name),'[]'::jsonb) FROM actual_relations WHERE oid IS NULL OR actual_kind::text<>relation_kind OR actual_owner<>owner_name) AS relation_missing,
  (SELECT coalesce(jsonb_agg(identity ORDER BY identity),'[]'::jsonb) FROM extra_relations) AS relation_extra,
  (SELECT coalesce(jsonb_agg(relation_name||'.'||trigger_name ORDER BY relation_name,trigger_name),'[]'::jsonb)
   FROM actual_required_triggers
   WHERE actual_trigger_name IS DISTINCT FROM trigger_name
      OR actual_tgenabled IS DISTINCT FROM expected_tgenabled
      OR actual_function_signature IS DISTINCT FROM function_signature) AS trigger_missing,
  (SELECT coalesce(jsonb_agg(identity ORDER BY identity),'[]'::jsonb) FROM extra_triggers) AS trigger_extra,
  (SELECT coalesce(jsonb_agg(member ORDER BY member),'[]'::jsonb) FROM actual_extension WHERE extversion<>'1.3' OR owner_name<>'postgres' OR schema_name<>'public') AS extension_extra,
  (SELECT coalesce(jsonb_agg(identity ORDER BY identity),'[]'::jsonb) FROM actual_overloads WHERE identity NOT IN('public.digest(bytea, text)','public.digest(text, text)','public.gen_random_bytes(integer)')) AS overload_extra,
  (SELECT coalesce(jsonb_agg(member ORDER BY member),'[]'::jsonb) FROM members) AS member_array,
  (SELECT count(DISTINCT member) FROM members) AS member_unique_count
),
document AS (
 SELECT f.*,
  jsonb_build_object(
   'abi','schema54_object_count_evidence_v1',
   'server_version_num',f.server_version_num,
   'schema_version',f.schema_version,
   'schema_dirty',f.schema_dirty,
   'counts',jsonb_build_object(
    'functions',f.function_count,
    'relations',f.relation_count,
    'triggers',f.trigger_count,
    'extensions',f.extension_count,
    'overloads',f.overload_count,
    'members',jsonb_array_length(f.member_array)
   ),
   'missing',jsonb_build_object(
    'functions',f.function_missing,
    'relations',f.relation_missing,
    'triggers',f.trigger_missing,
    'extensions',CASE WHEN f.extension_count=1 THEN '[]'::jsonb ELSE '["pgcrypto"]'::jsonb END,
    'overloads',CASE WHEN f.overload_count=3 THEN '[]'::jsonb ELSE '["pgcrypto-required"]'::jsonb END
   ),
   'extra',jsonb_build_object(
    'functions',f.function_extra,
    'relations',f.relation_extra,
    'triggers',f.trigger_extra,
    'extensions',f.extension_extra,
    'overloads',f.overload_extra
   ),
   'members',f.member_array
  ) AS doc
 FROM facts f
)
SELECT jsonb_build_object(
 'transport','schema54_catalog_transport_v1',
 'accepted',server_version_num=160014
  AND schema_version=54
  AND NOT schema_dirty
  AND NOT pg_is_in_recovery()
  AND function_count=31
  AND relation_count=23
  AND trigger_count=17
  AND evidence_trigger_expected_count=17
  AND ambient_trigger_expected_count=10
  AND required_trigger_expected_count=27
  AND required_trigger_unique_key_count=27
  AND extension_count=1
  AND overload_count=3
  AND jsonb_array_length(member_array)=75
  AND member_unique_count=75
  AND function_missing='[]'::jsonb AND function_extra='[]'::jsonb
  AND relation_missing='[]'::jsonb AND relation_extra='[]'::jsonb
  AND trigger_missing='[]'::jsonb AND trigger_extra='[]'::jsonb
  AND extension_extra='[]'::jsonb AND overload_extra='[]'::jsonb,
 'document_json',doc::text
)::text
FROM document;
ROLLBACK;
