\set ON_ERROR_STOP on

CREATE TABLE late_evidence_tombstone_candidate.contract_assertions(
  assertion_name text PRIMARY KEY, passed boolean NOT NULL, detail text NOT NULL);

CREATE FUNCTION late_evidence_tombstone_candidate.assert_contract_v1(
  p_name text,p_passed boolean,p_detail text)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  INSERT INTO late_evidence_tombstone_candidate.contract_assertions
    VALUES(p_name,coalesce(p_passed,false),p_detail);
  IF NOT coalesce(p_passed,false) THEN
    RAISE EXCEPTION 'contract assertion failed: %: %',p_name,p_detail;
  END IF;
END $$;
REVOKE ALL ON FUNCTION late_evidence_tombstone_candidate.assert_contract_v1(text,boolean,text) FROM PUBLIC;

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'production_schema_unchanged',
 NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n
   ON n.oid=c.relnamespace WHERE n.nspname<>'late_evidence_tombstone_candidate'
   AND c.relname LIKE 'late_evidence_tombstone%'),
 'candidate objects are confined to the isolated schema');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'public_schema_denied',
 NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n,
   LATERAL pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a
   WHERE n.nspname='late_evidence_tombstone_candidate' AND a.grantee=0
     AND a.privilege_type='USAGE'),
 'PUBLIC has no candidate schema usage');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'public_functions_denied',
 NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n
  ON n.oid=p.pronamespace WHERE n.nspname='late_evidence_tombstone_candidate'
 AND EXISTS(SELECT 1 FROM pg_catalog.aclexplode(
       coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
       WHERE a.grantee=0 AND a.privilege_type='EXECUTE')),
 'PUBLIC executes no candidate function');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'runtime_roles_denied',
 NOT EXISTS(
   SELECT 1 FROM (VALUES('w2cpay_api'),('w2cpay_watcher'),('w2cpay_worker'),
                      ('w2cpay_readonly'),('w2cpay_matcher')) r(role_name)
   JOIN pg_catalog.pg_roles pr ON pr.rolname=r.role_name
   WHERE pg_catalog.has_schema_privilege(pr.oid,'late_evidence_tombstone_candidate','USAGE')),
 'no production runtime role receives candidate capability');

WITH expected_relations(relname) AS (VALUES
 ('resolution_commands'),('invoice_history'),('audit_records'),('outbox_events'),
 ('settlement_tombstones'),('evidence_dispositions'),('chain_transactions'),
 ('review_findings'),('resolution_commit_proofs'),('safe_through_sets'),
 ('safe_through_observations'),('chain_assets'),('manual_review_source_cases'),
 ('manual_review_source_case_resolutions')
), expected_guards(relname,tgname,tgtype,tgenabled,tgfoid,shape_ok) AS (
 SELECT e.relname,e.relname||g.suffix,g.tgtype,'O'::"char",
        'late_evidence_tombstone_candidate.reject_immutable_mutation_v1()'::regprocedure::oid,
        true
 FROM expected_relations e
 CROSS JOIN (VALUES('_immutable',27::smallint),('_no_truncate',34::smallint))
   AS g(suffix,tgtype)
), actual_guards(relname,tgname,tgtype,tgenabled,tgfoid,shape_ok) AS (
 SELECT c.relname,t.tgname,t.tgtype,t.tgenabled,t.tgfoid,
        t.tgqual IS NULL AND t.tgattr::text='' AND t.tgnargs=0
        AND t.tgparentid=0 AND t.tgconstraint=0
        AND NOT t.tgdeferrable AND NOT t.tginitdeferred
        AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='late_evidence_tombstone_candidate'
   AND NOT t.tgisinternal
   AND (EXISTS(SELECT 1 FROM expected_relations e WHERE e.relname=c.relname)
        OR t.tgfoid=
          'late_evidence_tombstone_candidate.reject_immutable_mutation_v1()'::regprocedure::oid
        OR pg_catalog.right(t.tgname,length('_immutable'))='_immutable'
        OR pg_catalog.right(t.tgname,length('_no_truncate'))='_no_truncate')
), guard_difference AS (
 (SELECT * FROM expected_guards EXCEPT ALL SELECT * FROM actual_guards)
 UNION ALL
 (SELECT * FROM actual_guards EXCEPT ALL SELECT * FROM expected_guards)
)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'immutable_row_and_truncate_guards',
 (SELECT count(*)=28 FROM expected_guards)
 AND NOT EXISTS(SELECT 1 FROM guard_difference),
 'each immutable relation has exactly one enabled row guard and one enabled truncate guard bound to the rejecting function');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'no_cascade_foreign_keys',
 NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c
   JOIN pg_catalog.pg_class r ON r.oid=c.conrelid
   JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace
   WHERE n.nspname='late_evidence_tombstone_candidate' AND c.contype='f'
     AND c.confdeltype='c'),
 'all candidate foreign keys reject cascading deletion');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'separate_epoch_and_runtime_generation',
 pg_catalog.to_regclass('late_evidence_tombstone_candidate.money_epoch') IS NOT NULL
 AND EXISTS(SELECT 1 FROM late_evidence_tombstone_candidate.money_epoch
            WHERE singleton AND money_path_epoch=1)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
   WHERE a.attrelid='late_evidence_tombstone_candidate.money_epoch'::regclass
     AND a.attname='money_path_epoch' AND NOT a.attisdropped),
 'money epoch is a separate singleton and not an alias column on M46 runtime state');

WITH defs AS (
 SELECT p.proname,pg_catalog.pg_get_functiondef(p.oid) d
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='late_evidence_tombstone_candidate'
)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'lock_order_static',
 (SELECT strpos(d,'infra.runtime_disposition_v1')<strpos(d,'pg_advisory_xact_lock_shared')
          AND strpos(d,'pg_advisory_xact_lock_shared')<
              strpos(d,'FROM late_evidence_tombstone_candidate.money_epoch')
    FROM defs WHERE proname='begin_ordinary_v1'),
 'ordinary path locks live runtime, stable shared gate, separate epoch, activity, assets');

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'fixed_expired_no_reopen',
 v LIKE '%i.status<>''MANUAL_REVIEW''%'
 AND v LIKE '%SET status=''EXPIRED''%'
 AND v NOT LIKE '%SET settlement_generation=%'
 AND pg_catalog.pg_get_function_arguments(
   'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure)
     NOT ILIKE '%target%'
 AND pg_catalog.pg_get_function_arguments(
   'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure)
     NOT SIMILAR TO '%(provider|operator|trust|manifest|observation|safe_block|safe_hash)%'
 AND v NOT LIKE '%SET status=''PENDING''%'
 AND v NOT LIKE '%SET status=''CANCELLED''%'
 AND v LIKE '%original_target_status)%'
 AND v LIKE '%''MANUAL_REVIEW'');%'
 AND v LIKE '%result_original_status:=''MANUAL_REVIEW'';result_current_status:=''EXPIRED''%',
 'M5 derives EXPIRED after locks and exposes no target, PENDING, CANCELLED, or g+1') FROM d;

WITH defs AS (
 SELECT
  pg_catalog.pg_get_functiondef(
   'late_evidence_tombstone_candidate.record_inbound_evidence_under_lock_v1(uuid,uuid,text,integer,text,numeric,bigint,text,timestamp with time zone,bigint,bigint)'::regprocedure) inbound,
  pg_catalog.pg_get_functiondef(
   'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure) m5
)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'persisted_created_at_inclusive_window',
 (SELECT count(*)=1 FROM pg_catalog.pg_constraint c
   WHERE c.conrelid='late_evidence_tombstone_candidate.invoices'::regclass
     AND c.contype='c'
     AND pg_catalog.pg_get_constraintdef(c.oid) ~ 'matching_from[[:space:]]*=[[:space:]]*created_at')
 AND inbound ~ 'p_block_timestamp[[:space:]]*>=[[:space:]]*i[.]created_at'
 AND m5 ~ 't[.]block_timestamp[[:space:]]*>=[[:space:]]*i[.]created_at',
 'the immutable invoice created_at is the inclusive historical lower bound') FROM defs;

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'strict_address_reuse_quarantine',
 (SELECT count(*)=2 FROM pg_catalog.pg_constraint c
   WHERE c.conrelid=ANY(ARRAY[
     'late_evidence_tombstone_candidate.invoices'::regclass,
     'late_evidence_tombstone_candidate.settlement_tombstones'::regclass])
     AND c.contype='c'
     AND pg_catalog.pg_get_constraintdef(c.oid) ~
       'address_reuse_after[[:space:]]*>[[:space:]]*matching_until'),
 'both live invoices and immutable tombstones require reuse strictly after the window');

WITH defs AS (
 SELECT string_agg(pg_catalog.pg_get_functiondef(p.oid),E'\n' ORDER BY p.proname) v
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='late_evidence_tombstone_candidate'
   AND p.proname IN('create_invoice_v1','test_seed_invoice_v1',
     'record_inbound_evidence_v1','record_inbound_evidence_under_lock_v1','commit_claim_v1')
)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'canonical_atomic_domain_everywhere',
 (SELECT count(*)=4 AND bool_and(a.atttypid='numeric'::regtype AND a.atttypmod=-1)
    FROM pg_catalog.pg_attribute a
   WHERE (a.attrelid,a.attname) IN(
    ('late_evidence_tombstone_candidate.invoices'::regclass,'expected_amount_atomic'),
    ('late_evidence_tombstone_candidate.chain_transactions'::regclass,'amount_atomic'),
    ('late_evidence_tombstone_candidate.settlement_tombstones'::regclass,'expected_amount_atomic'),
    ('late_evidence_tombstone_candidate.payment_allocations'::regclass,'allocated_amount_atomic')))
 AND (SELECT count(*)=4 FROM pg_catalog.pg_constraint c
   WHERE c.conrelid=ANY(ARRAY[
    'late_evidence_tombstone_candidate.invoices'::regclass,
    'late_evidence_tombstone_candidate.chain_transactions'::regclass,
    'late_evidence_tombstone_candidate.settlement_tombstones'::regclass,
    'late_evidence_tombstone_candidate.payment_allocations'::regclass])
   AND pg_catalog.pg_get_constraintdef(c.oid) LIKE
     '%is_canonical_positive_atomic_v1%')
 AND (SELECT (length(v)-length(replace(v,'is_canonical_positive_atomic_v1','')))/
                   length('is_canonical_positive_atomic_v1')>=5 FROM defs),
 'untyped numeric CHECKs and all create/record/commit entries reject non-digit atomic values');

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.create_invoice_v1(uuid,uuid,text,numeric,interval,text)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'db_clock_create_and_cross_row_quarantine',
 pg_catalog.pg_get_function_arguments(
  'late_evidence_tombstone_candidate.create_invoice_v1(uuid,uuid,text,numeric,interval,text)'::regprocedure)
   NOT ILIKE '%timestamp%'
 AND strpos(v,'lock_address_scope_v1')<strpos(v,'db_from:=pg_catalog.clock_timestamp()')
 AND strpos(v,'db_from:=pg_catalog.clock_timestamp()')<
     strpos(v,'assert_address_reuse_available_v1')
 AND v LIKE '%insert_invoice_under_lock_v1%'
 AND pg_catalog.to_regprocedure(
  'late_evidence_tombstone_candidate.test_seed_invoice_v1(uuid,uuid,text,numeric,timestamp with time zone,timestamp with time zone,text)') IS NOT NULL,
 'production create derives DB time under the address lock; arbitrary history is test-seed only') FROM d;

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'source_case_resolution_binding',
 pg_catalog.to_regclass(
   'late_evidence_tombstone_candidate.manual_review_source_case_resolutions') IS NOT NULL
 AND NOT EXISTS(
   SELECT 1 FROM (VALUES
    ('source_case_id'),('source_case_version'),('source_case_reason'),
    ('resolution_command_id'),('actor_id'),('resolution_reason'),('target_status'),
    ('history_id'),('audit_id'),('outbox_id'),('effect_digest')) required(attname)
   WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
     WHERE a.attrelid=
       'late_evidence_tombstone_candidate.manual_review_source_case_resolutions'::regclass
       AND a.attname=required.attname AND a.attnum>0 AND NOT a.attisdropped))
 AND v LIKE '%INSERT INTO late_evidence_tombstone_candidate.manual_review_source_case_resolutions%'
 AND v LIKE '%VALUES(source_resolution_id,source_case.id,source_case.case_version,source_case.reason,%'
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a
   WHERE a.attrelid='late_evidence_tombstone_candidate.settlement_tombstones'::regclass
     AND a.attname='source_case_resolution_id' AND a.attnum>0 AND NOT a.attisdropped),
 'one append-only source-case resolution binds command, actor, reason, version, and effects') FROM d;

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'scoped_canonical_snapshot_digests',
 (SELECT count(*)=5 FROM pg_catalog.pg_attribute a
   WHERE a.attrelid='late_evidence_tombstone_candidate.settlement_tombstones'::regclass
     AND a.attname=ANY(ARRAY['transaction_evidence_digest','finality_snapshot_digest',
       'allocation_snapshot_digest','reconciliation_snapshot_digest',
       'payment_effect_snapshot_digest'])
     AND a.attnum>0 AND NOT a.attisdropped)
 AND v LIKE '%''SETTLEMENT_SCOPE_V1''%'
 AND v LIKE '%''TRANSACTION_SNAPSHOT_V1''%'
 AND v LIKE '%''FINALITY_SNAPSHOT_V1''%'
 AND v LIKE '%''ALLOCATION_DISPOSITION_SNAPSHOT_V1''%'
 AND v LIKE '%''RECONCILIATION_SNAPSHOT_V1''%'
 AND v LIKE '%''PAYMENT_EFFECT_SNAPSHOT_V1''%'
 AND v LIKE '%digest_jsonb_v1(jsonb_build_array(%'
 AND v LIKE '%timestamp_epoch_micros_v1%'
 AND v LIKE '%activity,i.payment_address,i.id::text,i.settlement_generation%'
 AND v LIKE '%x.tombstone_id%'
 AND v LIKE '%x.candidate_set_count%'
 AND v LIKE '%x.candidate_set_digest%'
 AND v LIKE '%c.tombstone_id%'
 AND v LIKE '%wd.webhook_event_id%'
 AND v LIKE '%wa.webhook_delivery_id%'
 AND v LIKE '%assert_no_lock_collision_v1(%'
 AND v LIKE '%scope_lock_key_v1(i.chain_asset_id,i.payment_address)%'
 AND v LIKE '%exact_lock_key_v1(i.id,i.settlement_generation)%'
 AND v NOT LIKE '%string_agg(%',
 'scope and five canonical snapshots bind exact asset/address/invoice/generation evidence') FROM d;

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(uuid,uuid,text,uuid,bigint,bigint,uuid,bigint,bytea,uuid)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'm5_replay_precedes_activity_and_effects',
 strpos(v,'SELECT * INTO existing')>0
 AND strpos(v,'SELECT * INTO existing')<
     strpos(v,'UPDATE late_evidence_tombstone_candidate.scope_activity')
 AND strpos(v,'RETURN NEXT;RETURN;')<
     strpos(v,'UPDATE late_evidence_tombstone_candidate.scope_activity')
 AND strpos(v,'UPDATE late_evidence_tombstone_candidate.scope_activity')<
     strpos(v,'INSERT INTO late_evidence_tombstone_candidate.resolution_commands')
 AND v LIKE '%existing.deployment_id<>m.deployment_id%'
 AND v LIKE '%existing.database_system_identifier<>m.database_system_identifier%'
 AND v LIKE '%existing.external_primary_epoch>m.external_primary_epoch%'
 AND v NOT LIKE '%existing.external_primary_lease_digest<>m.external_primary_lease_digest%'
 AND v NOT LIKE '%existing.external_primary_lease_valid_until<>m.external_primary_lease_valid_until%',
 'same-authority replay returns before activity, epoch, and effect mutation') FROM d;

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.commit_claim_v1(uuid,uuid,text,integer,text,numeric,bigint,text,timestamp with time zone)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'stale_40001_before_dml',
 strpos(v,'claimed_epoch<>e')<strpos(v,'record_inbound_evidence_under_lock_v1')
 AND strpos(v,'ERRCODE=''40001''')<strpos(v,'record_inbound_evidence_under_lock_v1'),
 'current gate is acquired before claim epoch compare and all effect DML') FROM d;

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.commit_claim_v1(uuid,uuid,text,integer,text,numeric,bigint,text,timestamp with time zone)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'claim_locked_replay_and_single_cas',
 strpos(v,'FOR UPDATE')>0
 AND strpos(v,'FOR UPDATE')<strpos(v,'record_inbound_evidence_under_lock_v1')
 AND v LIKE '%c.result_transaction_id=p_transaction_id%'
 AND v LIKE '%claim result payload replay mismatch%'
 AND v LIKE '%claim completed after activity fence; retry immutable readback%'
 AND v LIKE '%count(*) FILTER (%result_invoice_id=c.invoice_id AND result_generation=c.claimed_generation%'
 AND v LIKE '%WHERE id=p_claim_id AND status=''CLAIMED''%'
 AND v LIKE '%GET DIAGNOSTICS n=ROW_COUNT%'
 AND v LIKE '%claim cursor CAS lost%'
 AND v LIKE '%cursor_value=cursor_value+1%'
 AND (length(v)-length(replace(v,'lock_activity_assets_v1','')))/
       length('lock_activity_assets_v1')=1
 AND strpos(v,'record_inbound_evidence_under_lock_v1')<strpos(v,'cursor_value=cursor_value+1'),
 'claim replay is locked and one CLAIMED-to-COMMITTED CAS owns one cursor advance') FROM d;

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'm52_mutator_sealed',
 pg_catalog.pg_get_functiondef(
  'payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure)
   ~ 'ERRCODE[[:space:]]*=[[:space:]]*''55000'''
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p,
   LATERAL pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
   WHERE p.oid='payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure
     AND a.grantee=0 AND a.privilege_type='EXECUTE')
 AND NOT pg_catalog.has_function_privilege('w2cpay_watcher',
  'payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure,'EXECUTE'),
 'Schema54 M52 mutator still raises 55000 and is ungranted');

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'm53_classifier_read_only',
 (SELECT provolatile='s' AND pg_catalog.pg_get_functiondef(oid) !~* '\m(insert|update|delete|truncate)\M'
    FROM pg_catalog.pg_proc
   WHERE oid='payments.classify_cumulative_candidate_internal_v1(uuid)'::regprocedure),
 'M53 classifier remains STABLE and contains no mutating statement');

WITH d AS (SELECT pg_catalog.pg_get_functiondef(
 'late_evidence_tombstone_candidate.append_commit_proof_v1(uuid,pg_lsn,bigint,bytea,bytea,integer,pg_lsn,uuid,bigint,bytea)'::regprocedure) v)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'post_commit_proof_fail_disabled',
 v ~ 'ERRCODE[[:space:]]*=[[:space:]]*''55000'''
 AND v NOT LIKE '%INSERT INTO late_evidence_tombstone_candidate.resolution_commit_proofs%',
 'single-node candidate cannot mint caller-authored durability proof') FROM d;

-- Fixed candidate roots used by the executable concurrency contract.
INSERT INTO late_evidence_tombstone_candidate.chain_assets
 (id,network,chain_id,asset_code,token_contract,token_contract_canonical,decimals)
VALUES
 ('10000000-0000-0000-0000-000000000001','TRON','mainnet','USDT',
  'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6),
 ('10000000-0000-0000-0000-000000000002','TRON','mainnet','USDT2',
  'TCANDIDATESECONDASSET0000000000000',decode('410000000000000000000000000000000000000001','hex'),6);
INSERT INTO late_evidence_tombstone_candidate.scope_activity
 (chain_asset_id,activity_version,last_epoch,updated_at)
SELECT id,0,1,pg_catalog.clock_timestamp()
FROM late_evidence_tombstone_candidate.chain_assets;

SELECT late_evidence_tombstone_candidate.record_safe_through_set_v1(
 '70000000-0000-0000-0000-000000000001','10000000-0000-0000-0000-000000000001',
 500,repeat('a',64),pg_catalog.clock_timestamp()+interval '1 day',
 ARRAY['provider-group-a','provider-group-b'],ARRAY['operator-a','operator-b'],
 ARRAY['trust-root-a','trust-root-b'],ARRAY['infra-a','infra-b'],
 ARRAY[repeat('b',64),repeat('c',64)],
 ARRAY['aaaaaaaa-0000-4000-8000-000000000001'::uuid,
       'aaaaaaaa-0000-4000-8000-000000000002'::uuid]);

SELECT late_evidence_tombstone_candidate.record_safe_through_set_v1(
 '70000000-0000-0000-0000-000000000002','10000000-0000-0000-0000-000000000001',
 500,repeat('a',64),
 (SELECT safe_timestamp FROM late_evidence_tombstone_candidate.safe_through_sets
   WHERE id='70000000-0000-0000-0000-000000000001'),
 ARRAY['provider-group-b','provider-group-a'],ARRAY['operator-b','operator-a'],
 ARRAY['trust-root-b','trust-root-a'],ARRAY['infra-b','infra-a'],
 ARRAY[repeat('c',64),repeat('b',64)],
 ARRAY['aaaaaaaa-0000-4000-8000-000000000002'::uuid,
       'aaaaaaaa-0000-4000-8000-000000000001'::uuid]);

SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'safe_manifest_array_order_canonical',
 (SELECT count(*)=2 AND count(DISTINCT candidate_manifest_digest)=1
    FROM late_evidence_tombstone_candidate.safe_through_sets
   WHERE id IN('70000000-0000-0000-0000-000000000001',
               '70000000-0000-0000-0000-000000000002')),
 'the same observation set has one manifest regardless of caller array order');

-- Lease coverage must include transaction start and remain live.  The nested
-- subtransaction rolls the synthetic drift back after the expected failure.
DO $$BEGIN
 BEGIN
  UPDATE late_evidence_tombstone_candidate.money_epoch
     SET external_primary_lease_valid_from=pg_catalog.clock_timestamp()+interval '1 hour';
  PERFORM * FROM late_evidence_tombstone_candidate.begin_ordinary_v1(
    ARRAY['10000000-0000-0000-0000-000000000001'::uuid]);
  RAISE EXCEPTION 'future-start lease unexpectedly accepted';
 EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL; END;
END $$;

CREATE FUNCTION late_evidence_tombstone_candidate.test_resolve_v1(
 p_command uuid,p_invoice uuid,p_idempotency text,p_expected_version bigint DEFAULT 1,
 p_expected_generation bigint DEFAULT 1)
RETURNS TABLE(command_id uuid,tombstone_id uuid,original_status text,current_status text,
              epoch_before bigint,epoch_after bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE m late_evidence_tombstone_candidate.money_epoch%ROWTYPE;i late_evidence_tombstone_candidate.invoices%ROWTYPE;
BEGIN
 SELECT * INTO STRICT m FROM late_evidence_tombstone_candidate.money_epoch WHERE singleton;
 SELECT * INTO STRICT i FROM late_evidence_tombstone_candidate.invoices WHERE id=p_invoice;
 RETURN QUERY SELECT * FROM late_evidence_tombstone_candidate.resolve_no_valid_payment_v1(
   p_command,p_invoice,p_idempotency,'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   p_expected_version,p_expected_generation,m.deployment_id,m.external_primary_epoch,
   m.external_primary_lease_digest,'70000000-0000-0000-0000-000000000001');
END $$;
REVOKE ALL ON FUNCTION late_evidence_tombstone_candidate.test_resolve_v1(uuid,uuid,text,bigint,bigint) FROM PUBLIC;

-- Future windows and a caller-selected state cannot be smuggled into M5.
SELECT late_evidence_tombstone_candidate.test_seed_invoice_v1(
 '20000000-0000-0000-0000-000000000001','10000000-0000-0000-0000-000000000001',
 'TFUTUREWINDOW',1000000,pg_catalog.clock_timestamp(),
 pg_catalog.clock_timestamp()+interval '1 hour','MANUAL_REVIEW');
BEGIN ISOLATION LEVEL SERIALIZABLE;
DO $$BEGIN
 BEGIN
  PERFORM * FROM late_evidence_tombstone_candidate.test_resolve_v1(
   '30000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000001','future-window');
  RAISE EXCEPTION 'future window unexpectedly closed';
 EXCEPTION WHEN object_not_in_prerequisite_state THEN NULL; END;
END $$;
COMMIT;

-- Cross-domain collision and immutable row operations fail closed.
DO $$DECLARE k bigint;BEGIN
 k:=late_evidence_tombstone_candidate.global_gate_key_v1(1);
 BEGIN
  PERFORM late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
   k,ARRAY[k],'{}'::bigint[],'{}'::bigint[]);
  RAISE EXCEPTION 'collision unexpectedly accepted';
 EXCEPTION WHEN program_limit_exceeded THEN NULL; END;
END $$;

WITH keys AS (
 SELECT late_evidence_tombstone_candidate.global_gate_key_v1(1) g,
        late_evidence_tombstone_candidate.asset_lock_key_v1(
          '10000000-0000-0000-0000-000000000001') a,
        late_evidence_tombstone_candidate.scope_lock_key_v1(
          '10000000-0000-0000-0000-000000000001','TCOMPLETECOLLISIONSET') s,
        late_evidence_tombstone_candidate.exact_lock_key_v1(
          '2f000000-0000-0000-0000-000000000001',1) x
), checked AS MATERIALIZED (
 SELECT late_evidence_tombstone_candidate.assert_no_lock_collision_v1(
   g,ARRAY[a],ARRAY[s],ARRAY[x]) FROM keys
)
SELECT late_evidence_tombstone_candidate.assert_contract_v1(
 'complete_single_asset_collision_set',
 (SELECT count(DISTINCT v)=4 FROM keys,LATERAL unnest(ARRAY[g,a,s,x]) AS u(v))
 AND EXISTS(SELECT 1 FROM checked),
 'one invocation checks global, asset, address, and exact invoice domains together');

CREATE ROLE late_evidence_candidate_attacker NOLOGIN;
DO $$BEGIN
 BEGIN
  EXECUTE 'SET LOCAL ROLE late_evidence_candidate_attacker';
  PERFORM count(*) FROM late_evidence_tombstone_candidate.invoices;
  RAISE EXCEPTION 'direct candidate DML role unexpectedly reached schema';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
DROP ROLE late_evidence_candidate_attacker;

DO $$DECLARE bad text;BEGIN
 SELECT string_agg(assertion_name,',' ORDER BY assertion_name) INTO bad
  FROM late_evidence_tombstone_candidate.contract_assertions WHERE NOT passed;
 IF bad IS NOT NULL THEN RAISE EXCEPTION 'failed assertions: %',bad;END IF;
 IF (SELECT count(*) FROM late_evidence_tombstone_candidate.contract_assertions)<>23 THEN
  RAISE EXCEPTION 'static assertion ledger incomplete';END IF;
END $$;

SELECT 'LATE_EVIDENCE_TOMBSTONE_STATIC_OK|1';
