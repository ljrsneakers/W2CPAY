package finalityanchorwitnessclientv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const (
	testPrincipalIDV2 = "principal.client.v2"
	testNamespaceV2   = "floor.client.v2"
	testTransitionV2  = "commit-bundle"
)

var zeroDigestTestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type memoryStoreClientV2 struct {
	mu      sync.Mutex
	state   finalityanchorexactledgerv2.StateV2
	policy  finalityanchorexactledgerv2.ProtectedVerificationV2
	records map[string]finalityanchorexactledgerv2.RecordV2
	now     time.Time
}

func (store *memoryStoreClientV2) WithLinearizableKeyTransaction(
	_ context.Context,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	records := make(map[string]finalityanchorexactledgerv2.RecordV2, len(store.records))
	for key, record := range store.records {
		records[key] = record
	}
	tx := &memoryTransactionClientV2{state: store.state, policy: store.policy, records: records, now: store.now}
	if err := fn(tx); err != nil {
		return err
	}
	store.state, store.records = tx.state, tx.records
	return nil
}

type memoryTransactionClientV2 struct {
	state    finalityanchorexactledgerv2.StateV2
	policy   finalityanchorexactledgerv2.ProtectedVerificationV2
	records  map[string]finalityanchorexactledgerv2.RecordV2
	now      time.Time
	reserved string
}

func (tx *memoryTransactionClientV2) LoadProtectedVerificationForShare(
	context.Context,
	finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.policy, nil
}

func (tx *memoryTransactionClientV2) ProtectedNow(context.Context) (time.Time, error) {
	return tx.now, nil
}

func (tx *memoryTransactionClientV2) LookupSlot(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	record, exists := tx.records[memoryKeyClientV2(key)]
	if !exists {
		return finalityanchorexactledgerv2.MissingSlotV2(), nil
	}
	return finalityanchorexactledgerv2.RecordSlotV2(record)
}

func (tx *memoryTransactionClientV2) ReserveMissingKey(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) error {
	value := memoryKeyClientV2(key)
	if _, exists := tx.records[value]; exists || tx.reserved != "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.reserved = value
	return nil
}

func (tx *memoryTransactionClientV2) LoadStateForUpdate(context.Context, string) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.state, nil
}

func (tx *memoryTransactionClientV2) AssertStateVersionAncestor(
	context.Context,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
) error {
	return finalityanchorexactledgerv2.ErrStoreInvariant
}

func (tx *memoryTransactionClientV2) Publish(
	_ context.Context,
	_ finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	_ finalityanchorexactledgerv2.TransitionV2,
) error {
	if tx.reserved == "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.state = after
	tx.records[tx.reserved] = record
	return nil
}

func memoryKeyClientV2(key finalityanchorexactledgerv2.KeyV2) string {
	fields, _ := key.FieldsV2()
	return fields.PrincipalID + "\x00" + fields.IdempotencyKey
}

func exactRecordFixtureV2(t *testing.T) ([]byte, []byte) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	principalBinding := testDigestV2([]byte("opaque-client-principal-binding"))
	pendingState := testDigestV2([]byte("client-pending-state"))
	currentDigest := testDigestV2(chain.CurrentCheckpointRaw)
	prepareDigest := testDigestV2(chain.PrepareRaw)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		CurrentEpoch: chain.Prepare.CurrentEpoch, CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256,
		NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
		HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
		PendingStateSHA256:   pendingState, TransitionOperation: testTransitionV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.client.real.prepare", IdempotencyKey: "idem.client.real.prepare",
		Operation:      finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: testNamespaceV2, PrincipalBindingSHA256: principalBinding,
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: currentDigest,
		ExpectedPendingPrepareSHA256: zeroDigestTestV2,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               testDigestV2(evidence), Evidence: evidence,
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(finalityanchorexactresultv2.ResponseV2{
		Schema:    finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Operation: request.Operation, MutationRequestSHA256: requestDigest,
		Status:       finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64:       base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
		WitnessStateSequence: 2, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: prepareDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	receipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: testNamespaceV2,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		MutationOperation: request.Operation, TransitionOperation: testTransitionV2,
		MutationRequestSHA256: requestDigest, RequestEvidenceSchema: request.EvidenceSchema,
		RequestEvidenceSHA256: request.EvidenceSHA256, ArtifactType: finalityflooranchor.PrepareSchemaV1,
		ArtifactSHA256: prepareDigest, BeforeStateSequence: 1, AfterStateSequence: 2,
		BeforeCurrentCheckpointSHA256: currentDigest,
		BeforePendingPrepareSHA256:    zeroDigestTestV2, BeforePendingStateSHA256: zeroDigestTestV2,
		AfterCurrentCheckpointSHA256: currentDigest, AfterPendingPrepareSHA256: prepareDigest,
		AfterPendingStateSHA256: pendingState, AfterPendingTransitionOperation: testTransitionV2,
	}
	state, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: testNamespaceV2, Sequence: 1, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: zeroDigestTestV2, PendingStateSHA256: zeroDigestTestV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
		PrincipalID: testPrincipalIDV2, AuthorizedStateNamespace: testNamespaceV2,
		AuthorizedPrincipalBindingSHA256: principalBinding, CurrentAuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: chain.Trust.Sequence, MinimumStateSequence: 1,
		TrustRaw: chain.TrustRaw, TrustPin: chain.TrustPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStoreClientV2{state: state, policy: policy, records: map[string]finalityanchorexactledgerv2.RecordV2{}, now: now}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: testPrincipalIDV2})
	if err != nil {
		t.Fatal(err)
	}
	factory := func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		factoryRequest []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		if !bytes.Equal(factoryRequest, requestRaw) {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("request drift")
		}
		startedAt, err := signing.StartedAtV2()
		if err != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, err
		}
		value := receipt
		value.CompletedAt = startedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
		receiptRaw, err := chain.SignExactResultReceipt(value)
		if err != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, err
		}
		return finalityanchorexactledgerv2.NewResultMaterialV2(finalityanchorexactledgerv2.ResultMaterialFieldsV2{
			CanonicalRequestRaw: requestRaw, CanonicalResponseRaw: responseRaw,
			SignedReceiptRaw: receiptRaw, ArtifactRaw: chain.PrepareRaw,
			BeforeCheckpointRaw: chain.CurrentCheckpointRaw,
		})
	}
	outcome, err := engine.Execute(context.Background(), call, requestRaw, factory)
	if err != nil || outcome.KindV2() != finalityanchorexactledgerv2.OutcomeAppliedV2 {
		t.Fatalf("execute outcome=%s err=%v", outcome.KindV2(), err)
	}
	record, err := outcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	return requestRaw, recordRaw
}
