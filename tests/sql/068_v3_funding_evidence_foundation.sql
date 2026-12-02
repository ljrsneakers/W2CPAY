\set ON_ERROR_STOP on
DO $$DECLARE c text;f regprocedure:='payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1() WHERE result_version=54 AND NOT result_dirty) THEN RAISE EXCEPTION 'schema54 required';END IF;
 SELECT pg_get_constraintdef(oid) INTO c FROM pg_constraint WHERE conrelid='payments.payment_allocations'::regclass AND conname='ck_payment_allocation_v28_v2_v3_evidence';
 IF c NOT LIKE '%discovery_evidence_contract_version = 2%discovery_batch_id IS NOT NULL%discovery_provenance_transaction_id IS NULL%'
 OR c NOT LIKE '%discovery_evidence_contract_version = 3%discovery_batch_id IS NULL%discovery_provenance_transaction_id = blockchain_transaction_id%'
 OR c NOT LIKE '%discovery_promotion_id IS NOT NULL%activation_attestation_id IS NOT NULL%' THEN RAISE EXCEPTION 'V2/V3 provenance XOR drift';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_provenance' AND confrelid='chain.chain_discovery_transaction_provenance_v1'::regclass)
 OR NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_promotion' AND confrelid='chain.chain_discovery_promotions_v1'::regclass)
 OR NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_activation' AND confrelid='chain.chain_production_activation_attestations_v1'::regclass) THEN RAISE EXCEPTION 'V3 provenance FK missing';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_provenance_aggregation')
 OR NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_promotion_aggregation')
 OR NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_promotion_activation') THEN
  RAISE EXCEPTION 'V3 provenance/promotion/activation same-chain FK missing';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conname='fk_allocation_v3_provenance_activation') THEN
  RAISE EXCEPTION 'V3 provenance exact activation binding missing';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint k
  WHERE k.conname='fk_allocation_v3_provenance'
   AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='payments.payment_allocations'::regclass AND attname='discovery_provenance_transaction_id')]::smallint[]
   AND k.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='chain.chain_discovery_transaction_provenance_v1'::regclass AND attname='blockchain_transaction_id')]::smallint[]) THEN
  RAISE EXCEPTION 'V3 provenance FK column mapping drift';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='payments.payment_allocations'::regclass
  AND tgname='ct_assert_v28_payment_allocation' AND tgdeferrable AND tginitdeferred AND NOT tgisinternal)
 OR pg_get_functiondef('payments.assert_v28_payment_allocation_v1()'::regprocedure)
  NOT LIKE '%match_contract_version IS DISTINCT FROM 1%' THEN
  RAISE EXCEPTION 'legacy deferred allocation assertion does not fail-close V2/V3';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p,LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))x WHERE p.oid=f AND x.grantee<>p.proowner AND x.privilege_type='EXECUTE') THEN RAISE EXCEPTION 'mutator capability escaped';END IF;
 BEGIN PERFORM * FROM payments.process_finalized_tron_cumulative_matches_v2(1);RAISE EXCEPTION 'mutator ran';EXCEPTION WHEN SQLSTATE'55000' THEN NULL;END;
 IF has_table_privilege('w2cpay_matcher','payments.payment_allocations','INSERT,UPDATE,DELETE')
 OR has_table_privilege('w2cpay_matcher','payments.v3_cumulative_allocation_evidence_v1','SELECT') THEN RAISE EXCEPTION 'matcher relation capability escaped';END IF;
 IF EXISTS(SELECT 1 FROM information_schema.role_table_grants g WHERE g.table_schema='payments'
  AND g.table_name='v3_cumulative_allocation_evidence_v1' AND g.privilege_type='SELECT'
  AND g.grantee NOT IN('w2cpay_backup','w2cpay_table_owner')) THEN RAISE EXCEPTION 'V3 evidence view leaked';END IF;
 IF (SELECT string_agg(column_name,',' ORDER BY ordinal_position) FROM information_schema.columns
   WHERE table_schema='payments' AND table_name='v3_cumulative_allocation_evidence_v1')
  NOT LIKE '%finality_decision_id%wallet_compliance_check_id%confirmed_at%allocation_sequence%eligibility_class%idempotency_key_sha256%cumulative_evidence_sha256%discovery_provenance_transaction_id%discovery_aggregation_id%discovery_promotion_id%activation_attestation_id%' THEN RAISE EXCEPTION 'V3 manifest view omits evidence';END IF;
 IF NOT EXISTS(SELECT 1 FROM infra.restore_manifest_v2_domains WHERE ordinal=34 AND included_from_schema_version=54 AND relation_name='payments.v3_cumulative_allocation_evidence_v1') OR (SELECT count(*) FROM infra.restore_manifest_v2_domains)<>34 THEN RAISE EXCEPTION 'schema54 manifest domain missing';END IF;
 IF pg_get_viewdef('payments.cumulative_payment_allocation_evidence_v2'::regclass)
  NOT LIKE '%discovery_evidence_contract_version IS DISTINCT FROM 3%'
 OR pg_get_viewdef('payments.v3_cumulative_allocation_evidence_v1'::regclass)
  NOT LIKE '%discovery_evidence_contract_version = 3%' THEN RAISE EXCEPTION 'V2/V3 manifest domains overlap';END IF;
END$$;
\echo 'SQL068 V3 funding evidence foundation: PASS'
