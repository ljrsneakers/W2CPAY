package finalityanchorwitnessadmissionpgv2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
	workflowauthority "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const (
	realAdmissionPrincipalV2        = "principal.candidate"
	realAdmissionNamespaceV2        = "floor.admission.pg.real"
	realAdmissionIntentV2           = "intent.admission.pg.real"
	realAdmissionIdemV2             = "idem.admission.pg.real"
	realAdmissionRevisionV2         = int64(19)
	realAdmissionTimeV2             = "2006-01-02T15:04:05.000000Z"
	realAdmissionRollbackFunctionV2 = "candidate_admission_commit_rollback_v2"
	realAdmissionRollbackTriggerV2  = "candidate_admission_commit_rollback_v2"
)

var realAdmissionZeroV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type realAdmissionMutationV2 struct {
	requestRaw, responseRaw, artifactRaw, checkpointRaw []byte
	receipt                                             finalityanchorsignedresultv2.SignedResultReceiptV2
}

type realAdmissionEndpointMaterialV2 struct {
	canonicalServerCABundleRaw []byte
	clientCertificateDER       []byte
}

type realIntentStoreV2 struct {
	authority finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2
}
type realIntentTxV2 struct {
	authority finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2
}

func (store realIntentStoreV2) WithLinearizableIntentCreation(_ context.Context, _ finalityanchorwitnessintentv2.IntentSpecV2, fn func(finalityanchorwitnessintentv2.TransactionV2) error) error {
	return fn(realIntentTxV2{authority: store.authority})
}
func (tx realIntentTxV2) LoadCurrentIntentAuthorityForUpdate(context.Context, finalityanchorwitnessintentv2.IntentSpecV2) (finalityanchorwitnessintentv2.ProtectedIntentAuthorityV2, error) {
	return tx.authority, nil
}
func (realIntentTxV2) InsertOrLoadResolveOnlyIntent(_ context.Context, value finalityanchorwitnessintentv2.DurableIntentV2) (finalityanchorwitnessintentv2.IntentSlotV2, error) {
	return finalityanchorwitnessintentv2.NewKnownNewIntentSlotV2(value)
}

func TestRealPGCanonicalEngineAdmissionV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_REAL_READY") != "1" {
		t.Skip("real PostgreSQL admission fixture disabled")
	}
	adminDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN")
	mutatorDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN")
	runtimeDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_RUNTIME_DSN")
	unknownProxyRuntimeDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_UNKNOWN_PROXY_RUNTIME_DSN")
	rollbackProxyRuntimeDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_ROLLBACK_PROXY_RUNTIME_DSN")
	if adminDSN == "" || mutatorDSN == "" || runtimeDSN == "" {
		t.Fatal("all admission PG DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	admin := mustPoolAdmissionV2(t, ctx, adminDSN)
	defer admin.Close()
	mutator := mustPoolAdmissionV2(t, ctx, mutatorDSN)
	defer mutator.Close()
	runtime := mustPoolAdmissionV2(t, ctx, runtimeDSN)
	defer runtime.Close()
	admissionRuntime := runtime
	if unknownProxyRuntimeDSN != "" {
		admissionRuntime = mustPoolAdmissionV2(t, ctx, unknownProxyRuntimeDSN)
		defer admissionRuntime.Close()
	}
	var rollbackRuntime *pgxpool.Pool
	if rollbackProxyRuntimeDSN != "" {
		rollbackRuntime = mustPoolAdmissionV2(t, ctx, rollbackProxyRuntimeDSN)
		defer rollbackRuntime.Close()
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	binding := realAdmissionDigestV2([]byte("admission-pg-real-binding"))
	pending := realAdmissionDigestV2([]byte("admission-pg-real-pending"))
	mutation := mustRealAdmissionMutationV2(t, chain, binding, pending)
	before := mustRealAdmissionStateV2(t, finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: realAdmissionNamespaceV2, Sequence: 1,
		CurrentCheckpointSHA256: realAdmissionDigestV2(chain.CurrentCheckpointRaw),
		PendingPrepareSHA256:    realAdmissionZeroV2, PendingStateSHA256: realAdmissionZeroV2,
	})
	seedExactAdmissionV2(t, ctx, admin, chain, binding, before)
	record := createRealAdmissionRecordV2(t, ctx, mutator, chain, mutation)
	resetExactAdmissionV2(t, ctx, admin, chain, binding, before)

	manifest, durable, effectID, endpointMaterial := mustRealAdmissionIntentV2(t, mutation.requestRaw, binding)
	provisionRealAdmissionV2(t, ctx, admin, chain, binding, before, manifest, durable, effectID, record, endpointMaterial)
	store, err := New(admissionRuntime, ConfigV2{PrincipalID: realAdmissionPrincipalV2, Mode: ModeAdmissionV2})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finalityanchorwitnessadmissionv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	directStore, err := New(runtime, ConfigV2{PrincipalID: realAdmissionPrincipalV2, Mode: ModeAdmissionV2})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := finalityanchorwitnessadmissionv2.NewIntentHandleV2(realAdmissionIntentV2)
	if err != nil {
		t.Fatal(err)
	}
	admissionRecord := record
	usedStorePinnedRecord := false
	if rollbackRuntime != nil {
		installRealAdmissionCommitRollbackFaultV2(t, admin)
		defer removeRealAdmissionCommitRollbackFaultV2(t, admin)
		rollbackStore, rollbackErr := New(rollbackRuntime, ConfigV2{PrincipalID: realAdmissionPrincipalV2, Mode: ModeAdmissionV2})
		if rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		rollbackEngine, rollbackErr := finalityanchorwitnessadmissionv2.NewEngineV2(rollbackStore)
		if rollbackErr != nil {
			t.Fatal(rollbackErr)
		}
		rollbackErr = rollbackEngine.Admit(ctx, handle, record)
		if finalityanchorwitnessadmissionv2.ClassOfV2(rollbackErr) != finalityanchorwitnessadmissionv2.FailureUnknownCommitV2 {
			t.Fatalf("rolled-back COMMIT acknowledgement loss was not classified unknown: %v", rollbackErr)
		}
		removeRealAdmissionCommitRollbackFaultV2(t, admin)

		expected, expectedErr := finalityanchorwitnessadmissionv2.NewExpectedConsumptionV2(record)
		if expectedErr != nil {
			t.Fatal(expectedErr)
		}
		resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 15*time.Second)
		resolution := directStore.ResolveConsumption(resolveCtx, handle, expected)
		resolveCancel()
		status, statusErr := resolution.StatusV2()
		if statusErr != nil || status != finalityanchorwitnessadmissionv2.ResolutionRolledBackResolveOnlyV2 {
			t.Fatalf("rolled-back admission did not freshly resolve RESOLVE_ONLY: status=%s err=%v", status, statusErr)
		}
		pinned, pinnedErr := resolution.RecordForLocalAdmissionV2()
		if pinnedErr != nil {
			t.Fatal(pinnedErr)
		}
		pinnedRaw, pinnedRawErr := pinned.CanonicalCopyV2()
		wantRaw, wantRawErr := record.CanonicalCopyV2()
		if pinnedRawErr != nil || wantRawErr != nil || !bytes.Equal(pinnedRaw, wantRaw) {
			t.Fatal("rollback resolution did not expose the Store-pinned exact Record")
		}
		admissionRecord = pinned
		usedStorePinnedRecord = true
		assertRealAdmissionRolledBackV2(t, ctx, admin, effectID)
		fmt.Println("FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_WIRE_ROLLBACK_ACK_SUPPRESSION_OK|1")
	}
	err = engine.Admit(ctx, handle, admissionRecord)
	if unknownProxyRuntimeDSN == "" && err != nil {
		t.Fatalf("canonical Engine admission: %v", err)
	}
	if unknownProxyRuntimeDSN != "" && finalityanchorwitnessadmissionv2.ClassOfV2(err) != finalityanchorwitnessadmissionv2.FailureUnknownCommitV2 {
		t.Fatalf("lost COMMIT acknowledgement was not classified unknown: %v", err)
	}
	assertRealAdmissionFactsV2(t, ctx, admin, effectID, admissionRecord)
	if usedStorePinnedRecord {
		fmt.Println("FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_STORE_PINNED_LOCAL_RETRY_OK|1")
	}
	directEngine, err := finalityanchorwitnessadmissionv2.NewEngineV2(directStore)
	if err != nil {
		t.Fatal(err)
	}
	if err = directEngine.Admit(ctx, handle, record); err == nil {
		t.Fatal("consumed intent replay unexpectedly admitted")
	}
	if unknownProxyRuntimeDSN != "" {
		fmt.Println("FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_WIRE_COMMIT_ACK_SUPPRESSION_OK|1")
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_REAL_ENGINE_OK|1")
}

func TestRealPGSeedsResolveOnlyIntentForFactoryV2(t *testing.T) {
	if os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_FACTORY_RESOLVE_ONLY_READY") != "1" {
		t.Skip("real PostgreSQL factory RESOLVE_ONLY fixture disabled")
	}
	adminDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_ADMIN_DSN")
	mutatorDSN := os.Getenv("W2CPAY_WITNESS_ADMISSION_PG_V2_MUTATOR_DSN")
	if adminDSN == "" || mutatorDSN == "" {
		t.Fatal("factory RESOLVE_ONLY admin and mutator DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin := mustPoolAdmissionV2(t, ctx, adminDSN)
	defer admin.Close()
	mutator := mustPoolAdmissionV2(t, ctx, mutatorDSN)
	defer mutator.Close()

	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	binding := realAdmissionDigestV2([]byte("admission-pg-real-binding"))
	pending := realAdmissionDigestV2([]byte("admission-pg-real-pending"))
	mutation := mustRealAdmissionMutationV2(t, chain, binding, pending)
	before := mustRealAdmissionStateV2(t, finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: realAdmissionNamespaceV2, Sequence: 1,
		CurrentCheckpointSHA256: realAdmissionDigestV2(chain.CurrentCheckpointRaw),
		PendingPrepareSHA256:    realAdmissionZeroV2, PendingStateSHA256: realAdmissionZeroV2,
	})
	seedExactAdmissionV2(t, ctx, admin, chain, binding, before)
	record := createRealAdmissionRecordV2(t, ctx, mutator, chain, mutation)
	resetExactAdmissionV2(t, ctx, admin, chain, binding, before)
	manifest, durable, effectID, endpointMaterial := mustRealAdmissionIntentV2(t, mutation.requestRaw, binding)
	provisionRealAdmissionV2(t, ctx, admin, chain, binding, before, manifest, durable, effectID, record, endpointMaterial)
	assertRealAdmissionRolledBackV2(t, ctx, admin, effectID)
	fmt.Println("FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_FACTORY_RESOLVE_ONLY_READY_OK|1")
}

func installRealAdmissionCommitRollbackFaultV2(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	removeRealAdmissionCommitRollbackFaultV2(t, admin)
	_, err := admin.Exec(context.Background(), `
create function w2cpay_finality_anchor_witness_admission_pg_v2.`+realAdmissionRollbackFunctionV2+`()
returns trigger language plpgsql as $$
begin
  raise exception using errcode='P2299', message='candidate deferred admission COMMIT rollback fault';
end $$;
revoke all on function w2cpay_finality_anchor_witness_admission_pg_v2.`+realAdmissionRollbackFunctionV2+`() from public;
create constraint trigger `+realAdmissionRollbackTriggerV2+`
after insert on w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
deferrable initially deferred for each row execute function
w2cpay_finality_anchor_witness_admission_pg_v2.`+realAdmissionRollbackFunctionV2+`()`)
	if err != nil {
		t.Fatal(err)
	}
}

func removeRealAdmissionCommitRollbackFaultV2(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	if _, err := admin.Exec(context.Background(), `
drop trigger if exists `+realAdmissionRollbackTriggerV2+`
on w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals;
drop function if exists w2cpay_finality_anchor_witness_admission_pg_v2.`+realAdmissionRollbackFunctionV2+`()
`); err != nil {
		t.Fatal(err)
	}
}

func assertRealAdmissionRolledBackV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, effect string) {
	t.Helper()
	var phase string
	var journal, tombstone, transition, outbox, ledger, state int
	err := admin.QueryRow(ctx, `select
  (select phase from w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents where intent_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals where effect_id=$2),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$2),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations where intent_id=$1),
  (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox where effect_id=$2),
  (select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots where principal_id=$3 and idempotency_key=$4),
  (select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions where state_namespace=$5 and state_sequence=2)`,
		realAdmissionIntentV2, effect, realAdmissionPrincipalV2, realAdmissionIdemV2, realAdmissionNamespaceV2,
	).Scan(&phase, &journal, &tombstone, &transition, &outbox, &ledger, &state)
	if err != nil {
		t.Fatal(err)
	}
	if phase != finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2 || journal != 0 || tombstone != 0 || transition != 0 || outbox != 0 || ledger != 0 || state != 0 {
		t.Fatalf("rollback phase=%s journal=%d tombstone=%d transition=%d outbox=%d ledger=%d state=%d", phase, journal, tombstone, transition, outbox, ledger, state)
	}
}

func mustPoolAdmissionV2(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	return pool
}

func mustRealAdmissionMutationV2(t *testing.T, chain finalityv5fixture.ExactResultAnchorChain, binding, pending string) realAdmissionMutationV2 {
	t.Helper()
	current := realAdmissionDigestV2(chain.CurrentCheckpointRaw)
	prepare := realAdmissionDigestV2(chain.PrepareRaw)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2, CurrentEpoch: chain.Prepare.CurrentEpoch,
		CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256, NextEpoch: chain.Prepare.NextEpoch,
		NextFloorSHA256: chain.Prepare.NextFloorSHA256, HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
		PendingStateSHA256: pending, TransitionOperation: chain.Prepare.Operation,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := finalityanchorexactresultv2.RequestV2{Schema: finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.admission.pg.real", IdempotencyKey: realAdmissionIdemV2,
		Operation: finalityanchorexactresultv2.OperationPrepare, StateNamespace: realAdmissionNamespaceV2,
		PrincipalBindingSHA256: binding, ExpectedStateSequence: 1, ExpectedCheckpointSHA256: current,
		ExpectedPendingPrepareSHA256: realAdmissionZeroV2, EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: realAdmissionDigestV2(evidence), Evidence: evidence}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Operation: request.Operation, MutationRequestSHA256: requestSHA, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepare,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(chain.PrepareRaw), WitnessStateSequence: 2,
		CurrentCheckpointSHA256: current, PendingPrepareSHA256: prepare,
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := finalityanchorsignedresultv2.SignedResultReceiptV2{Schema: finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin, AnchorTrustSequence: chain.Trust.Sequence,
		StateNamespace: realAdmissionNamespaceV2, PrincipalBindingSHA256: binding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey, MutationOperation: request.Operation,
		TransitionOperation: chain.Prepare.Operation, MutationRequestSHA256: requestSHA,
		RequestEvidenceSchema: request.EvidenceSchema, RequestEvidenceSHA256: request.EvidenceSHA256,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepare,
		BeforeStateSequence: 1, AfterStateSequence: 2, BeforeCurrentCheckpointSHA256: current,
		BeforePendingPrepareSHA256: realAdmissionZeroV2, BeforePendingStateSHA256: realAdmissionZeroV2,
		AfterCurrentCheckpointSHA256: current, AfterPendingPrepareSHA256: prepare, AfterPendingStateSHA256: pending,
		AfterPendingTransitionOperation: chain.Prepare.Operation}
	return realAdmissionMutationV2{requestRaw: requestRaw, responseRaw: responseRaw, artifactRaw: chain.PrepareRaw, checkpointRaw: chain.CurrentCheckpointRaw, receipt: receipt}
}

func mustRealAdmissionStateV2(t *testing.T, fields finalityanchorexactledgerv2.StateFieldsV2) finalityanchorexactledgerv2.StateV2 {
	t.Helper()
	value, err := finalityanchorexactledgerv2.NewStateV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
func realAdmissionDigestV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func seedExactAdmissionV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, chain finalityv5fixture.ExactResultAnchorChain, binding string, before finalityanchorexactledgerv2.StateV2) {
	t.Helper()
	beforeRaw, _ := before.CanonicalCopyV2()
	beforeSHA, _ := before.SHA256V2()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		sql  string
		args []any
	}{
		{`truncate table w2cpay_finality_anchor_exact_ledger_pg_v2.transition_log,w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions,w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots,w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies,w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations,w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces`, nil},
		{`insert into w2cpay_finality_anchor_exact_ledger_pg_v2.state_namespaces(state_namespace) values($1)`, []any{realAdmissionNamespaceV2}},
		{`insert into w2cpay_finality_anchor_exact_ledger_pg_v2.principal_authorizations(principal_id,state_namespace,principal_binding_sha256,authorization_generation,active) values($1,$2,$3,3,true)`, []any{realAdmissionPrincipalV2, realAdmissionNamespaceV2, binding}},
		{`insert into w2cpay_finality_anchor_exact_ledger_pg_v2.trust_policies(principal_id,policy_generation,minimum_anchor_trust_sequence,minimum_state_sequence,trust_raw,trust_pin) values($1,2,$2,1,$3,$4)`, []any{realAdmissionPrincipalV2, int64(chain.Trust.Sequence), chain.TrustRaw, chain.TrustPin}},
		{`insert into w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions(state_namespace,state_sequence,state_sha256,state_raw,previous_sequence,previous_state_sha256,result_principal_id,result_idempotency_key) values($1,1,$2,$3,null,null,null,null)`, []any{realAdmissionNamespaceV2, beforeSHA, beforeRaw}},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func resetExactAdmissionV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, chain finalityv5fixture.ExactResultAnchorChain, binding string, before finalityanchorexactledgerv2.StateV2) {
	t.Helper()
	seedExactAdmissionV2(t, ctx, admin, chain, binding, before)
}

func createRealAdmissionRecordV2(t *testing.T, ctx context.Context, pool *pgxpool.Pool, chain finalityv5fixture.ExactResultAnchorChain, fixture realAdmissionMutationV2) finalityanchorexactledgerv2.RecordV2 {
	t.Helper()
	store, err := finalityanchorexactledgerpgv2.New(pool, finalityanchorexactledgerpgv2.ConfigV2{PrincipalID: realAdmissionPrincipalV2, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: realAdmissionPrincipalV2})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := engine.Execute(ctx, call, fixture.requestRaw, func(_ context.Context, _ finalityanchorexactledgerv2.StateV2, requestRaw []byte, signing finalityanchorexactledgerv2.SigningContextV2) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		if !bytes.Equal(requestRaw, fixture.requestRaw) {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("request drift")
		}
		started, startErr := signing.StartedAtV2()
		if startErr != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, startErr
		}
		receipt := fixture.receipt
		receipt.CompletedAt = started.UTC().Truncate(time.Microsecond).Format(realAdmissionTimeV2)
		receiptRaw, signErr := chain.SignExactResultReceipt(receipt)
		if signErr != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, signErr
		}
		return finalityanchorexactledgerv2.NewResultMaterialV2(finalityanchorexactledgerv2.ResultMaterialFieldsV2{CanonicalRequestRaw: fixture.requestRaw, CanonicalResponseRaw: fixture.responseRaw, SignedReceiptRaw: receiptRaw, ArtifactRaw: fixture.artifactRaw, BeforeCheckpointRaw: fixture.checkpointRaw})
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := outcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func mustRealAdmissionIntentV2(t *testing.T, requestRaw []byte, binding string) (finalityanchorwitnessintentv2.EndpointManifestV2, finalityanchorwitnessintentv2.DurableIntentV2, string, realAdmissionEndpointMaterialV2) {
	t.Helper()
	effect := realAdmissionDigestV2([]byte("effect.admission.pg.real"))
	witnessPolicy := realAdmissionDigestV2([]byte("witness-policy.admission.pg.real"))
	endpointMaterial, clientSPKI := mustRealAdmissionEndpointMaterialV2(t)
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(finalityanchorwitnessintentv2.EndpointManifestFieldsV2{HTTPSAuthority: "witness.example:443", ServerName: "witness.example", ALPN: finalityanchorwitnessintentv2.RequiredALPNV2, ServerSPKISHA256: realAdmissionDigestV2([]byte("server-spki")), ServerCABundleSHA256: realAdmissionDigestV2(endpointMaterial.canonicalServerCABundleRaw), ServerCAGeneration: 7, ClientPrincipalID: realAdmissionPrincipalV2, ClientCertificateSPKISHA256: clientSPKI, ClientSPKIMappingGeneration: 9, WitnessNamespace: realAdmissionNamespaceV2, WitnessPolicySHA256: witnessPolicy, PreparePath: finalityanchorwitnessintentv2.RequiredPreparePathV2, FinalizePath: finalityanchorwitnessintentv2.RequiredFinalizePathV2, ResolvePath: finalityanchorwitnessintentv2.RequiredResolvePathV2})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessintentv2.NewIntentSpecV2(finalityanchorwitnessintentv2.IntentSpecFieldsV2{IntentID: realAdmissionIntentV2, EffectID: effect, PrincipalID: realAdmissionPrincipalV2, CanonicalRequestRaw: requestRaw})
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	authority, err := finalityanchorwitnessintentv2.NewProtectedIntentAuthorityV2(finalityanchorwitnessintentv2.ProtectedIntentAuthorityFieldsV2{PrincipalID: realAdmissionPrincipalV2, AuthorizedEffectID: effect, AuthorizedStateNamespace: realAdmissionNamespaceV2, AuthorizedPrincipalBindingSHA256: binding, AllowedOperation: finalityanchorexactresultv2.OperationPrepare, AuthorizedIdempotencyKey: realAdmissionIdemV2, AuthorizedMutationRequestSHA256: requestSHA, CurrentPolicyRevision: uint64(realAdmissionRevisionV2), CurrentWitnessPolicySHA256: witnessPolicy, EndpointManifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	creator, err := finalityanchorwitnessintentv2.NewCreatorV2(realIntentStoreV2{authority: authority})
	if err != nil {
		t.Fatal(err)
	}
	result := creator.Create(context.Background(), spec)
	durable, err := result.IntentV2()
	if err != nil {
		t.Fatal(err)
	}
	return manifest, durable, effect, endpointMaterial
}

func mustRealAdmissionEndpointMaterialV2(t *testing.T) (realAdmissionEndpointMaterialV2, string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "admission PG fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: realAdmissionPrincipalV2},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, ca, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	caBundleRaw, err := finalityanchorwitnessdispatchv2.CanonicalServerCABundleV2([][]byte{caDER})
	if err != nil {
		t.Fatal(err)
	}
	return realAdmissionEndpointMaterialV2{canonicalServerCABundleRaw: caBundleRaw, clientCertificateDER: clientDER}, realAdmissionDigestV2(client.RawSubjectPublicKeyInfo)
}

func provisionRealAdmissionV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, chain finalityv5fixture.ExactResultAnchorChain, binding string, before finalityanchorexactledgerv2.StateV2, manifest finalityanchorwitnessintentv2.EndpointManifestV2, durable finalityanchorwitnessintentv2.DurableIntentV2, effect string, record finalityanchorexactledgerv2.RecordV2, endpointMaterial realAdmissionEndpointMaterialV2) {
	t.Helper()
	manifestFields, _ := manifest.FieldsV2()
	manifestRaw, _ := manifest.CanonicalCopyV2()
	manifestSHA, _ := manifest.SHA256V2()
	durableFields, _ := durable.FieldsV2()
	durableRaw, _ := durable.CanonicalCopyV2()
	durableSHA, _ := durable.SHA256V2()
	recordRaw, _ := record.CanonicalCopyV2()
	recordSHA, _ := record.SHA256V2()
	beforeRaw, _ := before.CanonicalCopyV2()
	beforeSHA, _ := before.SHA256V2()
	payloadValue, err := workflowauthority.NewEffectPayloadV2(workflowauthority.EffectPayloadFieldsV2{
		Schema: workflowauthority.EffectPayloadSchemaV2, BusinessRootID: "root.finality.primary",
		EffectID: effect, IntentID: realAdmissionIntentV2, DurableIntentSHA256: durableSHA,
		MutationRequestSHA256: durableFields.MutationRequestSHA256, OperationID: "operation.finality.primary",
		OperationKind: workflowauthority.EffectOperationV2, TargetAggregateID: "journal.finality.primary",
		ExpectedAggregateVersion: 7, ExpectedAggregateStateSHA256: realAdmissionDigestV2([]byte("workflow-before")),
		NextAggregateVersion: 8, NextAggregateStateSHA256: realAdmissionDigestV2([]byte("workflow-after")),
	})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := payloadValue.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, _ = tx.Exec(ctx, `truncate table w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities,w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations cascade`)
	statements := []struct {
		sql  string
		args []any
	}{
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations(server_ca_generation,server_ca_bundle_sha256) values($1,$2)`, []any{int64(manifestFields.ServerCAGeneration), manifestFields.ServerCABundleSHA256}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(manifest_sha256,manifest_raw,https_authority,server_name,alpn,server_spki_sha256,server_ca_bundle_sha256,server_ca_generation,client_principal_id,client_certificate_spki_sha256,client_spki_mapping_generation,witness_namespace,witness_policy_sha256,prepare_path,finalize_path,resolve_path) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, []any{manifestSHA, manifestRaw, manifestFields.HTTPSAuthority, manifestFields.ServerName, manifestFields.ALPN, manifestFields.ServerSPKISHA256, manifestFields.ServerCABundleSHA256, int64(manifestFields.ServerCAGeneration), manifestFields.ClientPrincipalID, manifestFields.ClientCertificateSPKISHA256, int64(manifestFields.ClientSPKIMappingGeneration), manifestFields.WitnessNamespace, manifestFields.WitnessPolicySHA256, manifestFields.PreparePath, manifestFields.FinalizePath, manifestFields.ResolvePath}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(principal_id,state_namespace,principal_binding_sha256,principal_authorization_generation,allowed_operation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active) values($1,$2,$3,3,$4,$5,$6,$7,true)`, []any{realAdmissionPrincipalV2, realAdmissionNamespaceV2, binding, finalityanchorexactresultv2.OperationPrepare, realAdmissionRevisionV2, manifestFields.WitnessPolicySHA256, manifestSHA}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials(server_ca_generation,server_ca_bundle_sha256,canonical_server_ca_bundle_raw) values($1,$2,$3)`, []any{int64(manifestFields.ServerCAGeneration), manifestFields.ServerCABundleSHA256, endpointMaterial.canonicalServerCABundleRaw}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(principal_id,mapping_generation,client_certificate_spki_sha256,client_certificate_chain_der,credential_locator) values($1,$2,$3,$4,$5)`, []any{realAdmissionPrincipalV2, int64(manifestFields.ClientSPKIMappingGeneration), manifestFields.ClientCertificateSPKISHA256, [][]byte{endpointMaterial.clientCertificateDER}, "credential.admission.pg.real"}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings(principal_id,mapping_generation,client_certificate_spki_sha256,active) values($1,$2,$3,true)`, []any{realAdmissionPrincipalV2, int64(manifestFields.ClientSPKIMappingGeneration), manifestFields.ClientCertificateSPKISHA256}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,effect_payload_operation_id,effect_payload_target_aggregate_id,effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64),true)`, []any{effect, realAdmissionIntentV2, realAdmissionPrincipalV2, realAdmissionIdemV2, realAdmissionNamespaceV2, durableFields.Operation, durableFields.MutationRequestSHA256, durableFields.CanonicalRequestRaw, realAdmissionRevisionV2, manifestSHA}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,policy_revision,phase,canonical_intent_sha256,canonical_intent_raw,observed_record_raw,observed_record_sha256) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'RESOLVE_ONLY',$11,$12,$13,$14)`, []any{realAdmissionIntentV2, effect, realAdmissionPrincipalV2, realAdmissionNamespaceV2, durableFields.Operation, realAdmissionIdemV2, durableFields.MutationRequestSHA256, durableFields.CanonicalRequestRaw, manifestSHA, realAdmissionRevisionV2, durableSHA, durableRaw, recordRaw, recordSHA}},
		{`insert into w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(effect_id,intent_id,outbox_id,payload_raw,payload_sha256) values($1,$2,$3,$4,$5)`, []any{effect, realAdmissionIntentV2, "outbox.admission.pg.real", payload, realAdmissionDigestV2(payload)}},
	}
	_ = beforeRaw
	_ = beforeSHA
	_ = chain
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("provision admission fixture: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func assertRealAdmissionFactsV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, effect string, record finalityanchorexactledgerv2.RecordV2) {
	t.Helper()
	recordRaw, _ := record.CanonicalCopyV2()
	var journal, tombstone, transition, outbox, ledger, state int
	var storedRecord []byte
	err := admin.QueryRow(ctx, `select (select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals where effect_id=$1),(select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones where effect_id=$1),(select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations where intent_id=$2),(select count(*) from w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox where effect_id=$1),(select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots where principal_id=$3 and idempotency_key=$4),(select count(*) from w2cpay_finality_anchor_exact_ledger_pg_v2.state_versions where state_namespace=$5 and state_sequence=2),(select canonical_raw from w2cpay_finality_anchor_exact_ledger_pg_v2.ledger_slots where principal_id=$3 and idempotency_key=$4)`, effect, realAdmissionIntentV2, realAdmissionPrincipalV2, realAdmissionIdemV2, realAdmissionNamespaceV2).Scan(&journal, &tombstone, &transition, &outbox, &ledger, &state, &storedRecord)
	if err != nil {
		t.Fatal(err)
	}
	if journal != 1 || tombstone != 1 || transition != 1 || outbox != 1 || ledger != 1 || state != 1 || !bytes.Equal(storedRecord, recordRaw) {
		t.Fatalf("facts journal=%d tombstone=%d transition=%d outbox=%d ledger=%d state=%d record=%t", journal, tombstone, transition, outbox, ledger, state, bytes.Equal(storedRecord, recordRaw))
	}
}
