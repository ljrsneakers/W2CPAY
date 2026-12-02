package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

type coordinatorE2ECountsV1 struct {
	allocations int64
	histories   int64
	outbox      int64
	holds       int64
	receipts    int64
	acks        int64
}

func TestRealPGDeliveryAppliesExactPaidOnceV1(t *testing.T) {
	if os.Getenv("W2CPAY_FA_COORDINATOR_E2E_READY") != "1" {
		t.Skip("real Schema57 coordinator delivery fixture disabled")
	}
	adminDSN := os.Getenv("W2CPAY_FA_COORDINATOR_E2E_ADMIN_DSN")
	admissionDSN := os.Getenv("W2CPAY_FA_COORDINATOR_E2E_ADMISSION_DSN")
	fenceDSN := os.Getenv("W2CPAY_FA_COORDINATOR_E2E_FENCE_DSN")
	workflowDSN := os.Getenv("W2CPAY_FA_COORDINATOR_E2E_WORKFLOW_DSN")
	if adminDSN == "" || admissionDSN == "" || fenceDSN == "" || workflowDSN == "" {
		t.Fatal("all Schema57 coordinator E2E DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if err = admin.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []ConfigV1{
		{
			Environment:                 "production",
			AdmissionDatabaseURL:        admissionDSN,
			FenceConsumptionDatabaseURL: fenceDSN,
			ExactPaidDatabaseURL:        workflowDSN,
			PoolMaxConnections:          2,
			PrincipalID:                 "principal.writer.wrong",
			BusinessRootID:              "root.finality.primary",
		},
		{
			Environment:                 "production",
			AdmissionDatabaseURL:        admissionDSN,
			FenceConsumptionDatabaseURL: fenceDSN,
			ExactPaidDatabaseURL:        workflowDSN,
			PoolMaxConnections:          2,
			PrincipalID:                 "principal.writer.schema56",
			BusinessRootID:              "root.finality.wrong",
		},
	} {
		invalidService, invalidErr := Open(ctx, invalid)
		if invalidService != nil || !errors.Is(invalidErr, ErrRuntimeBindingV1) {
			if invalidService != nil {
				closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = invalidService.Close(closeCtx)
				closeCancel()
			}
			t.Fatalf("invalid runtime authority binding was accepted: %v", invalidErr)
		}
	}
	service, err := Open(ctx, ConfigV1{
		Environment:                 "production",
		AdmissionDatabaseURL:        admissionDSN,
		FenceConsumptionDatabaseURL: fenceDSN,
		ExactPaidDatabaseURL:        workflowDSN,
		PoolMaxConnections:          2,
		PrincipalID:                 "principal.writer.schema56",
		BusinessRootID:              "root.finality.primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer closeCancel()
		if closeErr := service.Close(closeCtx); closeErr != nil {
			t.Errorf("close coordinator: %v", closeErr)
		}
	}()
	if contender, contenderErr := Open(ctx, ConfigV1{
		Environment:                 "production",
		AdmissionDatabaseURL:        admissionDSN,
		FenceConsumptionDatabaseURL: fenceDSN,
		ExactPaidDatabaseURL:        workflowDSN,
		PoolMaxConnections:          2,
		PrincipalID:                 "principal.writer.schema56",
		BusinessRootID:              "root.finality.primary",
	}); !errors.Is(contenderErr, ErrCoordinatorLeaseV1) {
		if contender != nil {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = contender.Close(closeCtx)
			closeCancel()
		}
		t.Fatalf("second same-database coordinator lease was not rejected: %v", contenderErr)
	}
	if err = service.Check(ctx); err != nil {
		t.Fatalf("check writable-primary runtime pools: %v", err)
	}
	coordinatorE2EProbeRuntimeACLDrift(t, ctx, admin, service)
	coordinatorE2EProbeCutoverDrift(t, ctx, admin, service)
	runner, err := NewDeliveryRunnerV1(service, "principal.writer.schema56", 30*time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	coordinatorE2EProbeMoneyOutbox(t, ctx, admin)
	before := coordinatorE2ECounts(t, ctx, admin)
	cycleCtx, cycleCancel := context.WithTimeout(ctx, 12*time.Second)
	err = runner.RunCycle(cycleCtx)
	cycleCancel()
	if err != nil {
		t.Fatal(err)
	}
	var jobState, lastResult, invoiceStatus string
	err = admin.QueryRow(ctx, `SELECT job.state,job.last_result,invoice.status
FROM w2cpay_finality_anchor_witness_admission_pg_v2.exact_paid_delivery_jobs AS job
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS intent
  ON intent.intent_id=job.intent_id
JOIN payments.invoices AS invoice ON invoice.invoice_no='inv_01K07100000000000000000000'
WHERE job.intent_id='intent.writer.schema56'`).Scan(&jobState, &lastResult, &invoiceStatus)
	if err != nil {
		t.Fatal(err)
	}
	if jobState != "APPLIED" || lastResult != "APPLIED_EXACT" || invoiceStatus != "PAID" {
		t.Fatalf("terminal state = %s/%s/%s", jobState, lastResult, invoiceStatus)
	}
	after := coordinatorE2ECounts(t, ctx, admin)
	if after.allocations <= before.allocations || after.histories <= before.histories ||
		after.outbox <= before.outbox || after.holds <= before.holds ||
		after.receipts != before.receipts+1 || after.acks != before.acks+1 {
		t.Fatalf("exact-paid deltas drifted: before=%+v after=%+v", before, after)
	}
	replayCtx, replayCancel := context.WithTimeout(ctx, 12*time.Second)
	err = runner.RunCycle(replayCtx)
	replayCancel()
	if err != nil {
		t.Fatal(err)
	}
	replayed := coordinatorE2ECounts(t, ctx, admin)
	if replayed != after {
		t.Fatalf("no-work replay changed money state: after=%+v replay=%+v", after, replayed)
	}
	if err = service.Check(ctx); err != nil {
		t.Fatalf("recheck writable-primary runtime pools: %v", err)
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err = service.Close(closeCtx); err != nil {
		closeCancel()
		t.Fatalf("release coordinator lease: %v", err)
	}
	closeCancel()
	successor, err := Open(ctx, ConfigV1{
		Environment:                 "production",
		AdmissionDatabaseURL:        admissionDSN,
		FenceConsumptionDatabaseURL: fenceDSN,
		ExactPaidDatabaseURL:        workflowDSN,
		PoolMaxConnections:          2,
		PrincipalID:                 "principal.writer.schema56",
		BusinessRootID:              "root.finality.primary",
	})
	if err != nil {
		t.Fatalf("coordinator lease was not reusable after exact close: %v", err)
	}
	coordinatorE2ETerminateLeaseBackend(t, ctx, admin)
	if err = successor.Check(ctx); !errors.Is(err, ErrCoordinatorLeaseV1) {
		t.Fatalf("terminated lease backend remained healthy: %v", err)
	}
	if _, err = successor.StartExactPaid(ctx, finalityanchorwitnessadmissionv2.IntentHandleV2{}, finalityanchorwitnessadmissionv2.ExpectedConsumptionV2{}); !errors.Is(err, ErrCoordinatorLeaseV1) {
		t.Fatalf("operation was admitted after lease backend termination: %v", err)
	}
	successorCloseCtx, successorCloseCancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err = successor.Close(successorCloseCtx); !errors.Is(err, ErrCoordinatorLeaseV1) {
		successorCloseCancel()
		t.Fatalf("lost-lease close did not report lease loss: %v", err)
	}
	successorCloseCancel()
}

func coordinatorE2EProbeCutoverDrift(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	service *ServiceV1,
) {
	t.Helper()
	const grant = `GRANT EXECUTE ON FUNCTION
payments.process_finalized_tron_exact_matches_v1(integer)
TO w2cpay_matcher`
	const revoke = `REVOKE EXECUTE ON FUNCTION
payments.process_finalized_tron_exact_matches_v1(integer)
FROM w2cpay_matcher`
	granted := false
	defer func() {
		if !granted {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, revoke)
	}()
	if _, err := admin.Exec(ctx, grant); err != nil {
		t.Fatal(err)
	}
	granted = true
	if err := service.Check(ctx); !errors.Is(err, ErrRuntimeBindingV1) {
		t.Fatalf("legacy Matcher reactivation was not rejected: %v", err)
	}
	if _, err := admin.Exec(ctx, revoke); err != nil {
		t.Fatal(err)
	}
	granted = false
	if err := service.Check(ctx); err != nil {
		t.Fatalf("runtime health did not recover after legacy Matcher revoke: %v", err)
	}
}

func coordinatorE2ETerminateLeaseBackend(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	const terminate = `SELECT pg_catalog.pg_terminate_backend(held.pid)
FROM pg_catalog.pg_locks AS held
JOIN pg_catalog.pg_database AS database ON database.oid=held.database
WHERE held.locktype='advisory'
  AND database.datname=pg_catalog.current_database()
  AND held.classid::bigint=(($1::bigint >> 32) & 4294967295)
  AND held.objid::bigint=($1::bigint & 4294967295)
  AND held.objsubid=1
  AND held.mode='ExclusiveLock'
  AND held.granted`
	var terminated bool
	if err := admin.QueryRow(ctx, terminate, coordinatorLeaseKeyV1).Scan(&terminated); err != nil || !terminated {
		t.Fatalf("terminate coordinator lease backend: terminated=%t err=%v", terminated, err)
	}
}

func coordinatorE2EProbeRuntimeACLDrift(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	service *ServiceV1,
) {
	t.Helper()
	const grantSchema = `GRANT USAGE ON SCHEMA
w2cpay_finality_anchor_witness_dispatch_pg_v2
TO w2cpay_fa_admission_login`
	const revokeSchema = `REVOKE USAGE ON SCHEMA
w2cpay_finality_anchor_witness_dispatch_pg_v2
FROM w2cpay_fa_admission_login`
	const grantFunction = `GRANT EXECUTE ON FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(text,text)
TO w2cpay_fa_admission_login`
	const revokeFunction = `REVOKE EXECUTE ON FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._assert_runtime_v2(text,text)
FROM w2cpay_fa_admission_login`
	grantedSchema := false
	grantedFunction := false
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if grantedFunction {
			_, _ = admin.Exec(cleanupCtx, revokeFunction)
		}
		if grantedSchema {
			_, _ = admin.Exec(cleanupCtx, revokeSchema)
		}
	}()
	if _, err := admin.Exec(ctx, grantSchema); err != nil {
		t.Fatal(err)
	}
	grantedSchema = true
	if _, err := admin.Exec(ctx, grantFunction); err != nil {
		t.Fatal(err)
	}
	grantedFunction = true
	if err := service.Check(ctx); !errors.Is(err, ErrRuntimeIdentityV1) {
		t.Fatalf("runtime ACL drift was not rejected: %v", err)
	}
	if _, err := admin.Exec(ctx, revokeFunction); err != nil {
		t.Fatal(err)
	}
	grantedFunction = false
	if _, err := admin.Exec(ctx, revokeSchema); err != nil {
		t.Fatal(err)
	}
	grantedSchema = false
	if err := service.Check(ctx); err != nil {
		t.Fatalf("runtime ACL health did not recover after exact revoke: %v", err)
	}
}

func coordinatorE2EProbeMoneyOutbox(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
) {
	t.Helper()
	tx, err := admin.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.Serializable, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = tx.Exec(ctx, `SET LOCAL ROLE w2cpay_fa_workflow_owner`); err != nil {
		t.Fatal(err)
	}
	var applied int64
	err = tx.QueryRow(ctx, `SELECT count(*)
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
  ._apply_v28_exact_paid_money_v1(
    (SELECT id FROM payments.invoices
     WHERE invoice_no='inv_01K07100000000000000000000'),
    (SELECT invoice_version FROM payments.invoices
     WHERE invoice_no='inv_01K07100000000000000000000'),
    repeat('d',64)
  )`).Scan(&applied)
	if err != nil || applied != 1 {
		t.Fatalf("rollback money probe apply: rows=%d err=%v", applied, err)
	}
	if _, err = tx.Exec(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	var rows, exact int64
	var evidence string
	err = tx.QueryRow(ctx, `WITH projected AS (
  SELECT outbox.aggregate_version,outbox.event_type,outbox.payload,
    jsonb_build_object(
      'match_contract_version',1,
      'payment_id',intent.payment_id,
      'invoice_no',invoice.invoice_no,
      'order_id',intent.external_order_id,
      'status',CASE outbox.event_type
        WHEN 'payment.detected' THEN 'DETECTED'
        WHEN 'payment.confirming' THEN 'CONFIRMING'
        WHEN 'payment.paid' THEN 'PAID' END,
      'funding_outcome','EXACT',
      'invoice_version',outbox.aggregate_version,
      'network',invoice.network,
      'asset',invoice.asset,
      'token_contract',invoice.token_contract,
      'address',invoice.payment_address,
      'expected_amount_atomic',invoice.expected_amount_atomic::text,
      'received_amount_atomic',transaction_row.amount_atomic::text,
      'txid',transaction_row.txid,
      'event_index',transaction_row.event_index,
      'block_number',transaction_row.block_number::text,
      'block_timestamp',transaction_row.block_timestamp::text,
      'paid_at',CASE WHEN outbox.event_type='payment.paid'
        THEN invoice.paid_at::text ELSE NULL END
    ) AS expected
  FROM payments.invoices AS invoice
  JOIN payments.payment_intents AS intent ON intent.id=invoice.payment_intent_id
  JOIN payments.payment_allocations AS allocation ON allocation.invoice_id=invoice.id
  JOIN chain.blockchain_transactions AS transaction_row
    ON transaction_row.id=allocation.blockchain_transaction_id
  JOIN infra.outbox_events AS outbox
    ON outbox.aggregate_type='INVOICE' AND outbox.aggregate_id=invoice.id
  WHERE invoice.invoice_no='inv_01K07100000000000000000000'
    AND outbox.event_type IN ('payment.detected','payment.confirming','payment.paid')
)
SELECT count(*),count(*) FILTER (WHERE payload=expected),
  coalesce(string_agg(
    aggregate_version::text||':'||event_type||':'||(payload=expected)::text,
    ',' ORDER BY aggregate_version
  ),'')
FROM projected`).Scan(&rows, &exact, &evidence)
	if err != nil || rows != 3 || exact != 3 {
		t.Fatalf("rollback money probe outbox rows=%d exact=%d evidence=%s err=%v", rows, exact, evidence, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

func coordinatorE2ECountsV1Query() string {
	return `SELECT
  (SELECT count(*) FROM payments.payment_allocations),
  (SELECT count(*) FROM payments.invoice_status_history),
  (SELECT count(*) FROM infra.outbox_events),
  (SELECT count(*) FROM fulfillment.holds),
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts),
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks)`
}

func coordinatorE2ECounts(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
) coordinatorE2ECountsV1 {
	t.Helper()
	var value coordinatorE2ECountsV1
	if err := pool.QueryRow(ctx, coordinatorE2ECountsV1Query()).Scan(
		&value.allocations,
		&value.histories,
		&value.outbox,
		&value.holds,
		&value.receipts,
		&value.acks,
	); err != nil {
		t.Fatal(err)
	}
	return value
}
