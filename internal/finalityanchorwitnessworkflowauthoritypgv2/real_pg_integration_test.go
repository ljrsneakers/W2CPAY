package finalityanchorwitnessworkflowauthoritypgv2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	admissionpg "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2"
	admission "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	fencepg "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencepgv2"
	core "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

func TestRealPGAdmissionFenceAppliesFinalityJournalExactlyOnceV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_REAL_READY") != "1" {
		t.Skip("real workflow authority PG fixture disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := openBoundedWorkflowPoolV2(ctx, os.Getenv("W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADMIN_DSN"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	runtime, err := openBoundedWorkflowPoolV2(ctx, os.Getenv("W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_RUNTIME_DSN"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	admissionRuntime, err := openBoundedWorkflowPoolV2(ctx, os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer admissionRuntime.Close()
	consumerRuntime, err := openBoundedWorkflowPoolV2(ctx, os.Getenv("W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_CONSUMER_DSN"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer consumerRuntime.Close()
	applyPool := runtime
	if proxyDSN := os.Getenv("W2CPAY_WITNESS_WORKFLOW_AUTHORITY_PG_V2_UNKNOWN_PROXY_RUNTIME_DSN"); proxyDSN != "" {
		applyPool, err = openBoundedWorkflowPoolV2(ctx, proxyDSN, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer applyPool.Close()
	}
	before := digestWorkflowPGV2([]byte("workflow-before"))
	if _, err = admin.Exec(ctx, `insert into w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256) values('root.finality.primary','journal.finality.primary',7,$1)`, before); err != nil {
		t.Fatal(err)
	}
	var effect string
	if err = admin.QueryRow(ctx, `select effect_id from w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals where intent_id='intent.admission.pg.real'`).Scan(&effect); err != nil {
		t.Fatal(err)
	}
	store, err := New(applyPool, ConfigV2{BusinessRootID: "root.finality.primary", Mode: ModeWorkflowAuthorityV2})
	if err != nil {
		t.Fatal(err)
	}
	var intentID, principalID string
	var observedRecordRaw []byte
	if err = admin.QueryRow(ctx, `select intent_id,principal_id,observed_record_raw from w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents where effect_id=$1`, effect).Scan(
		&intentID, &principalID, &observedRecordRaw,
	); err != nil {
		t.Fatal(err)
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(observedRecordRaw)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := admission.NewExpectedConsumptionV2(record)
	if err != nil {
		t.Fatal(err)
	}
	intentHandle, err := admission.NewIntentHandleV2(intentID)
	if err != nil {
		t.Fatal(err)
	}
	admissionStore, err := admissionpg.New(admissionRuntime, admissionpg.ConfigV2{
		PrincipalID: principalID, Mode: admissionpg.ModeAdmissionV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	fenceStore, err := fencepg.NewConsumptionResolverV2(consumerRuntime, principalID)
	if err != nil {
		t.Fatal(err)
	}
	consumptionAssembler, err := assembly.NewAssemblerV2(admissionStore, fenceStore)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := assembly.NewWorkflowCoordinatorV2(consumptionAssembler, store, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	handle, _ := core.NewEffectHandleV2("root.finality.primary", effect)
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_workflow_authority_pg_v2_owner login`); err != nil {
		t.Fatal(err)
	}
	driftedOwner := directStoreOrFatalWorkflowPGV2(t, runtime).ApplyOrResolve(ctx, handle)
	if status, statusErr := driftedOwner.StatusV2(); statusErr != nil || status != core.ResultManualConflictV2 {
		t.Fatalf("owner LOGIN drift did not fail closed: status=%s err=%v", status, statusErr)
	}
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_workflow_authority_pg_v2_owner nologin`); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_OWNER_ACL_OK|1")
	if _, err = admin.Exec(ctx, `grant usage on schema w2cpay_finality_anchor_witness_credential_rotation_pg_v2 to w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	driftedSchema := directStoreOrFatalWorkflowPGV2(t, runtime).ApplyOrResolve(ctx, handle)
	if status, statusErr := driftedSchema.StatusV2(); statusErr != nil || status != core.ResultManualConflictV2 {
		t.Fatalf("runtime schema USAGE drift did not fail closed: status=%s err=%v", status, statusErr)
	}
	if _, err = admin.Exec(ctx, `revoke usage on schema w2cpay_finality_anchor_witness_credential_rotation_pg_v2 from w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_SCHEMA_ACL_OK|1")
	if _, err = admin.Exec(ctx, `grant execute on function w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_change_v2() to w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	driftedFunction := directStoreOrFatalWorkflowPGV2(t, runtime).ApplyOrResolve(ctx, handle)
	if status, statusErr := driftedFunction.StatusV2(); statusErr != nil || status != core.ResultManualConflictV2 {
		t.Fatalf("runtime extra function EXECUTE drift did not fail closed: status=%s err=%v", status, statusErr)
	}
	if _, err = admin.Exec(ctx, `revoke execute on function w2cpay_finality_anchor_witness_workflow_authority_pg_v2._deny_change_v2() from w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_FUNCTION_ACL_OK|1")
	if _, err = admin.Exec(ctx, `grant temporary on database `+quoteIdentifierWorkflowPGV2(databaseNameWorkflowPGV2(t, ctx, admin))+` to w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	drifted := directStoreOrFatalWorkflowPGV2(t, runtime).ApplyOrResolve(ctx, handle)
	if status, statusErr := drifted.StatusV2(); statusErr != nil || status != core.ResultManualConflictV2 {
		t.Fatalf("runtime TEMP drift did not fail closed: status=%s err=%v", status, statusErr)
	}
	var preVersion int64
	var preReceipts int
	if err = admin.QueryRow(ctx, `select aggregate_version,(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections where business_root_id='root.finality.primary' and aggregate_id='journal.finality.primary'`).Scan(&preVersion, &preReceipts); err != nil {
		t.Fatal(err)
	}
	if preVersion != 7 || preReceipts != 0 {
		t.Fatalf("runtime privilege drift reached business state: version=%d receipts=%d", preVersion, preReceipts)
	}
	if _, err = admin.Exec(ctx, `revoke temporary on database `+quoteIdentifierWorkflowPGV2(databaseNameWorkflowPGV2(t, ctx, admin))+` from w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a`); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_DYNAMIC_ACL_OK|1")
	directStore, err := New(runtime, ConfigV2{BusinessRootID: "root.finality.primary", Mode: ModeWorkflowAuthorityV2})
	if err != nil {
		t.Fatal(err)
	}
	var tombstoneIntent, tombstoneRecord, tombstoneOutcome string
	if err = admin.QueryRow(ctx, `select intent_id,record_sha256,outcome_sha256 from
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$1`, effect).Scan(
		&tombstoneIntent, &tombstoneRecord, &tombstoneOutcome,
	); err != nil {
		t.Fatal(err)
	}
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `delete from
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$1`, effect)
	assertWorkflowManualConflictV2(t, ctx, directStore, handle, "missing tombstone")
	assertWorkflowBusinessFactsV2(t, ctx, admin, effect, 7, 0, 0)
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `insert into
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones(effect_id,intent_id,record_sha256,outcome_sha256)
values($1,$2,$3,$4)`, effect, tombstoneIntent, tombstoneRecord, tombstoneOutcome)

	var outboxID, outboxPayloadSHA string
	var outboxPayloadRaw []byte
	if err = admin.QueryRow(ctx, `select outbox_id,payload_raw,payload_sha256 from
w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox where effect_id=$1`, effect).Scan(
		&outboxID, &outboxPayloadRaw, &outboxPayloadSHA,
	); err != nil {
		t.Fatal(err)
	}
	tamperedPayload := []byte(`{}`)
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `update
w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
set payload_raw=$2,payload_sha256=$3 where outbox_id=$1`, outboxID, tamperedPayload, digestWorkflowPGV2(tamperedPayload))
	assertWorkflowManualConflictV2(t, ctx, directStore, handle, "tampered payload")
	assertWorkflowBusinessFactsV2(t, ctx, admin, effect, 7, 0, 0)
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `update
w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
set payload_raw=$2,payload_sha256=$3 where outbox_id=$1`, outboxID, outboxPayloadRaw, outboxPayloadSHA)
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_ADVERSARIAL_JOIN_OK|1")

	first := coordinator.CompleteAndApply(ctx, intentHandle, expected)
	firstStatus, firstStatusErr := first.StatusV2()
	proxyMode := applyPool != runtime
	if firstStatusErr != nil || (!proxyMode && firstStatus != assembly.WorkflowAppliedExactV2) ||
		(proxyMode && firstStatus != assembly.WorkflowUnknownV2) {
		t.Fatalf("first status=%s err=%v", firstStatus, firstStatusErr)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_ASSEMBLY_OK|1")
	freshCoordinator, err := assembly.NewWorkflowCoordinatorV2(consumptionAssembler, directStore, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 15*time.Second)
	second := freshCoordinator.CompleteAndApply(recoveryCtx, intentHandle, expected)
	recoveryCancel()
	if status, statusErr := second.StatusV2(); statusErr != nil || status != assembly.WorkflowAppliedExactV2 {
		t.Fatalf("replay status=%s err=%v", status, statusErr)
	}
	secondReceipt, _ := second.ReceiptV2()
	secondSHA, _ := secondReceipt.SHA256V2()
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_FRESH_RESOLUTION_OK|1")
	firstSHA := secondSHA
	if !proxyMode {
		firstReceipt, _ := first.ReceiptV2()
		firstSHA, _ = firstReceipt.SHA256V2()
	} else {
		t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK|1")
	}
	var ackEffect, ackReceipt string
	var acknowledgedAt time.Time
	if err = admin.QueryRow(ctx, `select effect_id,receipt_sha256,acknowledged_at from
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where outbox_id=$1`, outboxID).Scan(
		&ackEffect, &ackReceipt, &acknowledgedAt,
	); err != nil {
		t.Fatal(err)
	}
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `delete from
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where outbox_id=$1`, outboxID)
	assertWorkflowManualConflictV2(t, ctx, directStore, handle, "missing terminal outbox acknowledgement")
	assertWorkflowBusinessFactsV2(t, ctx, admin, effect, 8, 1, 0)
	mutateWorkflowAuthorityFactV2(t, ctx, admin, `insert into
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks(outbox_id,effect_id,receipt_sha256,acknowledged_at)
values($1,$2,$3,$4)`, outboxID, ackEffect, ackReceipt, acknowledgedAt)
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_PARTIAL_TERMINAL_OK|1")

	lockConnection, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockTransaction, err := lockConnection.Begin(ctx)
	if err != nil {
		lockConnection.Release()
		t.Fatal(err)
	}
	lockReleased := false
	defer func() {
		if lockReleased {
			return
		}
		rollbackCtx, rollbackCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer rollbackCancel()
		_ = lockTransaction.Rollback(rollbackCtx)
		lockConnection.Release()
	}()
	if _, err = lockTransaction.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended('W2CPAY_WORKFLOW_EFFECT_V2:' || length($1)::text || ':' || $1,0))`, effect); err != nil {
		t.Fatal(err)
	}
	fastReplayCtx, fastReplayCancel := context.WithTimeout(context.Background(), 3*time.Second)
	fastReplay := directStore.ApplyOrResolve(fastReplayCtx, handle)
	fastReplayCancel()
	if status, statusErr := fastReplay.StatusV2(); statusErr != nil || status != core.ResultAppliedExactV2 {
		t.Fatalf("terminal replay waited on mutation advisory lock: status=%s err=%v", status, statusErr)
	}
	fastReceipt, fastReceiptErr := fastReplay.ReceiptV2()
	if fastReceiptErr != nil {
		t.Fatal(fastReceiptErr)
	}
	fastSHA, fastSHAErr := fastReceipt.SHA256V2()
	if fastSHAErr != nil || fastSHA != secondSHA {
		t.Fatalf("terminal fast-path receipt drift: sha=%s err=%v", fastSHA, fastSHAErr)
	}
	if err = lockTransaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	lockConnection.Release()
	lockReleased = true
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_TERMINAL_FAST_PATH_OK|1")
	const concurrentReplays = 100
	var wait sync.WaitGroup
	statuses := make(chan assembly.WorkflowStatusV2, concurrentReplays)
	digests := make(chan string, concurrentReplays)
	for attempt := 0; attempt < concurrentReplays; attempt++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			replayCtx, replayCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer replayCancel()
			result := freshCoordinator.CompleteAndApply(replayCtx, intentHandle, expected)
			status, statusErr := result.StatusV2()
			if statusErr != nil {
				statuses <- assembly.WorkflowUnavailableV2
				return
			}
			statuses <- status
			receipt, receiptErr := result.ReceiptV2()
			if receiptErr != nil {
				return
			}
			digest, digestErr := receipt.SHA256V2()
			if digestErr == nil {
				digests <- digest
			}
		}()
	}
	wait.Wait()
	close(statuses)
	close(digests)
	statusCount := 0
	for status := range statuses {
		statusCount++
		if status != assembly.WorkflowAppliedExactV2 {
			t.Fatalf("concurrent replay status=%s", status)
		}
	}
	digestCount := 0
	for digest := range digests {
		digestCount++
		if digest != secondSHA {
			t.Fatalf("concurrent replay receipt drift: %s", digest)
		}
	}
	if statusCount != concurrentReplays || digestCount != concurrentReplays {
		t.Fatalf("concurrent replay evidence incomplete: statuses=%d digests=%d", statusCount, digestCount)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_100_REPLAY_OK|1")
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_SEALED_100_REPLAY_OK|1")
	var version int64
	var state string
	var receipts, acknowledgements int
	if err = admin.QueryRow(ctx, `select aggregate_version,aggregate_state_sha256,(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts where effect_id=$1),(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where effect_id=$1) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections where business_root_id='root.finality.primary' and aggregate_id='journal.finality.primary'`, effect).Scan(&version, &state, &receipts, &acknowledgements); err != nil {
		t.Fatal(err)
	}
	if firstSHA != secondSHA || version != 8 || state != digestWorkflowPGV2([]byte("workflow-after")) || receipts != 1 || acknowledgements != 1 {
		t.Fatalf("sha=%t version=%d state=%s receipts=%d acks=%d", firstSHA == secondSHA, version, state, receipts, acknowledgements)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_WORKFLOW_AUTHORITY_PG_V2_REAL_APPLIED_OK|1")
}

func openBoundedWorkflowPoolV2(ctx context.Context, dsn string, maxConns int32) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	config.MaxConns = maxConns
	return pgxpool.NewWithConfig(ctx, config)
}

func directStoreOrFatalWorkflowPGV2(t *testing.T, pool *pgxpool.Pool) *StoreV2 {
	t.Helper()
	store, err := New(pool, ConfigV2{BusinessRootID: "root.finality.primary", Mode: ModeWorkflowAuthorityV2})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func mutateWorkflowAuthorityFactV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	statement string,
	arguments ...any,
) {
	t.Helper()
	connection, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err = connection.Exec(ctx, "set session_replication_role='replica'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, resetErr := connection.Exec(resetCtx, "set session_replication_role='origin'"); resetErr != nil {
			t.Errorf("restore session_replication_role: %v", resetErr)
		}
	}()
	command, err := connection.Exec(ctx, statement, arguments...)
	if err != nil {
		t.Fatal(err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf("workflow authority fault mutation affected %d rows", command.RowsAffected())
	}
}

func assertWorkflowManualConflictV2(
	t *testing.T,
	ctx context.Context,
	store *StoreV2,
	handle core.EffectHandleV2,
	label string,
) {
	t.Helper()
	result := store.ApplyOrResolve(ctx, handle)
	status, err := result.StatusV2()
	if err != nil || status != core.ResultManualConflictV2 {
		t.Fatalf("%s status=%s err=%v", label, status, err)
	}
	if _, err = result.ReceiptV2(); err == nil {
		t.Fatalf("%s exposed an authoritative receipt", label)
	}
}

func assertWorkflowBusinessFactsV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	effect string,
	wantVersion int64,
	wantReceipts int,
	wantAcknowledgements int,
) {
	t.Helper()
	var version int64
	var receipts, acknowledgements int
	if err := admin.QueryRow(ctx, `select aggregate_version,
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts where effect_id=$1),
(select count(*) from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks where effect_id=$1)
from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections
where business_root_id='root.finality.primary' and aggregate_id='journal.finality.primary'`, effect).Scan(
		&version, &receipts, &acknowledgements,
	); err != nil {
		t.Fatal(err)
	}
	if version != wantVersion || receipts != wantReceipts || acknowledgements != wantAcknowledgements {
		t.Fatalf("workflow facts version=%d/%d receipts=%d/%d acknowledgements=%d/%d",
			version, wantVersion, receipts, wantReceipts, acknowledgements, wantAcknowledgements)
	}
}

func databaseNameWorkflowPGV2(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	var name string
	if err := pool.QueryRow(ctx, `select current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

func quoteIdentifierWorkflowPGV2(value string) string {
	result := `"`
	for _, character := range value {
		if character == '"' {
			result += `""`
		} else {
			result += string(character)
		}
	}
	return result + `"`
}

func digestWorkflowPGV2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
