\set ON_ERROR_STOP on

-- M52 is a fail-closed evidence foundation.  No runtime capability is enabled
-- until the complete cumulative matcher/containment migration is reviewed.
DO $$
DECLARE
    fn regprocedure :=
      'payments.process_finalized_tron_cumulative_matches_v2(integer)'::regprocedure;
    def text := pg_get_functiondef(fn);
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM infra.current_schema_version_v1()
        WHERE result_version=52 AND NOT result_dirty
    ) THEN
        RAISE EXCEPTION 'clean schema 52 required';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_proc p,
             LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
        WHERE p.oid=fn
          AND x.grantee<>p.proowner
          AND x.privilege_type='EXECUTE'
    ) THEN
        RAISE EXCEPTION 'non-owner received disabled M52 EXECUTE capability';
    END IF;

    IF def NOT LIKE '%M52 cumulative matcher capability is not activated%'
       OR def NOT LIKE '%ERRCODE=''55000''%' THEN
        RAISE EXCEPTION 'M52 disabled capability is not fail closed';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='payments.payment_allocations'::regclass
          AND conname='ck_payment_allocation_v28_v2_evidence'
          AND pg_get_constraintdef(oid) LIKE '%match_contract_version = 1%'
          AND pg_get_constraintdef(oid) LIKE '%match_contract_version = 2%'
          AND pg_get_constraintdef(oid) LIKE '%CUMULATIVE_ATOMIC%'
          AND pg_get_constraintdef(oid) LIKE '%POST_PAID%'
    ) THEN
        RAISE EXCEPTION 'disjoint V1/V2 evidence check missing';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname='payments'
          AND tablename='payment_allocations'
          AND indexname='uq_payment_allocations_event'
          AND indexdef LIKE '%blockchain_transaction_id%'
    ) THEN
        RAISE EXCEPTION 'cross-contract transaction uniqueness missing';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE schemaname='payments'
          AND tablename='payment_allocations'
          AND indexname='uq_payment_allocation_v2_idempotency'
          AND indexdef LIKE '%invoice_id%'
          AND indexdef NOT LIKE '%funding_contract_id%'
    ) THEN
        RAISE EXCEPTION 'V2 idempotency is not bound to authoritative invoice';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgrelid='payments.payment_allocations'::regclass
          AND tgname='ct_assert_v28_payment_allocation'
          AND tgdeferrable AND tginitdeferred AND NOT tgisinternal
    ) OR pg_get_functiondef(
       'payments.assert_v28_payment_allocation_v1()'::regprocedure
    ) NOT LIKE '%match_contract_version IS DISTINCT FROM 1%' THEN
        RAISE EXCEPTION 'legacy V28 deferred assertion does not fail closed for V2';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM infra.restore_manifest_v2_domains
        WHERE ordinal=33
          AND domain_name='cumulative_payment_allocation_evidence_v2'
          AND relation_name='payments.cumulative_payment_allocation_evidence_v2'
          AND included_from_schema_version=52
    ) THEN
        RAISE EXCEPTION 'M52 durable evidence omitted from restore manifest';
    END IF;

    IF (SELECT count(*) FROM infra.restore_manifest_v2_domains) <> 33 THEN
        RAISE EXCEPTION 'unexpected schema-52 manifest domain count';
    END IF;

    IF has_table_privilege('w2cpay_matcher',
       'payments.payment_allocations','INSERT,UPDATE,DELETE')
       OR has_table_privilege('w2cpay_matcher',
       'payments.cumulative_payment_allocation_evidence_v2','SELECT') THEN
        RAISE EXCEPTION 'matcher obtained relation capability';
    END IF;
END
$$;

-- Even the table owner cannot insert an orphan V2 shape: FK/check guards reject
-- it before any money aggregate is reachable.  The catalog assertion above,
-- separately, proves that the legacy deferred V28 trigger also remains attached
-- and fail-closes for a future otherwise-complete V2 row.
DO $$
BEGIN
    INSERT INTO payments.payment_allocations(
        invoice_id,blockchain_transaction_id,allocated_amount_atomic,
        match_method,status,reservation_id,discovery_batch_id,
        wallet_compliance_check_id,finality_decision_id,match_contract_version,
        confirmed_at,allocation_sequence,eligibility_class,
        idempotency_key_sha256,cumulative_evidence_sha256
    ) VALUES (
        infra.uuid_v7(),infra.uuid_v7(),1,'CUMULATIVE_ATOMIC','CONFIRMED',
        infra.uuid_v7(),infra.uuid_v7(),infra.uuid_v7(),infra.uuid_v7(),2,
        statement_timestamp(),1,'IN_WINDOW',
        decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex')
    );
    RAISE EXCEPTION 'table owner manufactured V2 allocation';
EXCEPTION WHEN foreign_key_violation OR check_violation THEN
    NULL;
END
$$;

DO $$
BEGIN
    PERFORM * FROM payments.process_finalized_tron_cumulative_matches_v2(1);
    RAISE EXCEPTION 'disabled cumulative matcher unexpectedly executed';
EXCEPTION WHEN SQLSTATE '55000' THEN
    NULL;
END
$$;

\echo 'SQL064 cumulative funding foundation: PASS'
