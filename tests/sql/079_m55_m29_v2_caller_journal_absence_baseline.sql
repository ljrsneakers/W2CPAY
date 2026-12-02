\set ON_ERROR_STOP on
-- Schema-54 read-only absence baseline. PASS does not authorize journal creation.
BEGIN READ ONLY;
DO $baseline$
DECLARE object_signature text;
BEGIN
  IF to_regclass('infra.paid_reconciliation_request_journal_v2') IS NOT NULL THEN
    RAISE EXCEPTION 'unreviewed M29 V2 caller journal exists in schema54';
  END IF;
  IF to_regclass('infra.paid_reconciliation_request_journal_audit_v2') IS NOT NULL THEN
    RAISE EXCEPTION 'unreviewed M29 V2 caller journal audit exists in schema54';
  END IF;
  IF to_regclass('infra.paid_reconciliation_primary_epoch_v2') IS NOT NULL THEN
    RAISE EXCEPTION 'unreviewed M29 V2 primary epoch fence exists in schema54';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_m55_request_dispatcher') THEN
    RAISE EXCEPTION 'unreviewed M29 V2 dispatcher capability exists in schema54';
  END IF;

  FOREACH object_signature IN ARRAY ARRAY[
    'infra.enqueue_paid_reconciliation_request_v2(uuid,integer)',
    'infra.claim_paid_reconciliation_requests_v2(integer,uuid,interval)',
    'infra.heartbeat_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,interval)',
    'infra.mark_paid_reconciliation_resolving_v2(uuid,bigint,bytea,bigint)',
    'infra.requeue_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)',
    'infra.complete_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint)',
    'infra.terminalize_paid_reconciliation_request_v2(uuid,bigint,bytea,bigint,text)',
    'infra.advance_paid_reconciliation_primary_epoch_v2(bigint,text)'
  ] LOOP
    IF to_regprocedure(object_signature) IS NOT NULL THEN
      RAISE EXCEPTION 'unreviewed M29 V2 journal API exists in schema54: %',
        object_signature;
    END IF;
  END LOOP;

  -- The payment-proof side must also remain absent on the same baseline.
  IF to_regclass('payments.paid_reconciliation_invocations_v2') IS NOT NULL OR
     to_regprocedure('payments.process_paid_reconciliation_v2(uuid,integer)') IS NOT NULL OR
     to_regprocedure('payments.resolve_paid_reconciliation_v2(uuid)') IS NOT NULL THEN
    RAISE EXCEPTION 'unreviewed M29 V2 payment proof objects exist in schema54';
  END IF;
END $baseline$;
ROLLBACK;
\echo 'SQL079 Schema54 M29 V2 durable caller journal absence baseline: PASS'
