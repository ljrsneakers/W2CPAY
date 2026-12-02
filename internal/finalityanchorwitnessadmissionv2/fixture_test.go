package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	testPrincipalV2                    = "principal.admission.v2"
	testNamespaceV2                    = "floor.admission.v2"
	testTransitionV2                   = "commit-bundle"
	testWitnessEndpointPolicyV2        = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPolicyRevisionV2        uint64 = 9
)

var testZeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type admissionFixtureV2 struct {
	now                time.Time
	validThrough       time.Time
	trustRaw           []byte
	trustPin           string
	principalBinding   string
	prepareState       finalityanchorexactledgerv2.StateV2
	preparedState      finalityanchorexactledgerv2.StateV2
	finalState         finalityanchorexactledgerv2.StateV2
	prepareRecord      finalityanchorexactledgerv2.RecordV2
	finalizeRecord     finalityanchorexactledgerv2.RecordV2
	prepareRequestRaw  []byte
	finalizeRequestRaw []byte
	prepareArtifact    []byte
	finalArtifact      []byte
	policy             ProtectedPolicyV2
}

type memoryExactStoreAdmissionV2 struct {
	mu      sync.Mutex
	state   finalityanchorexactledgerv2.StateV2
	policy  finalityanchorexactledgerv2.ProtectedVerificationV2
	records map[string]finalityanchorexactledgerv2.RecordV2
	now     time.Time
}

func (store *memoryExactStoreAdmissionV2) WithLinearizableKeyTransaction(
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
	tx := &memoryExactTxAdmissionV2{state: store.state, policy: store.policy, records: records, now: store.now}
	if err := fn(tx); err != nil {
		return err
	}
	store.state, store.records = tx.state, tx.records
	return nil
}

type memoryExactTxAdmissionV2 struct {
	state    finalityanchorexactledgerv2.StateV2
	policy   finalityanchorexactledgerv2.ProtectedVerificationV2
	records  map[string]finalityanchorexactledgerv2.RecordV2
	now      time.Time
	reserved string
}

func (tx *memoryExactTxAdmissionV2) LoadProtectedVerificationForShare(
	context.Context,
	finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.policy, nil
}

func (tx *memoryExactTxAdmissionV2) ProtectedNow(context.Context) (time.Time, error) {
	return tx.now, nil
}

func (tx *memoryExactTxAdmissionV2) LookupSlot(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	record, exists := tx.records[exactKeyV2(key)]
	if !exists {
		return finalityanchorexactledgerv2.MissingSlotV2(), nil
	}
	return finalityanchorexactledgerv2.RecordSlotV2(record)
}

func (tx *memoryExactTxAdmissionV2) ReserveMissingKey(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) error {
	value := exactKeyV2(key)
	if tx.reserved != "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	if _, exists := tx.records[value]; exists {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.reserved = value
	return nil
}

func (tx *memoryExactTxAdmissionV2) LoadStateForUpdate(context.Context, string) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.state, nil
}

func (tx *memoryExactTxAdmissionV2) AssertStateVersionAncestor(
	context.Context,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
) error {
	return finalityanchorexactledgerv2.ErrStoreInvariant
}

func (tx *memoryExactTxAdmissionV2) Publish(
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

func exactKeyV2(key finalityanchorexactledgerv2.KeyV2) string {
	fields, _ := key.FieldsV2()
	return fields.PrincipalID + "\x00" + fields.IdempotencyKey
}

func newAdmissionFixtureV2(t *testing.T) admissionFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 10, 2, 0, 0, 0, time.UTC)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	principalBinding := fixtureDigestV2([]byte("admission-principal-binding"))
	pendingState := fixtureDigestV2([]byte("admission-pending-state"))
	currentDigest := fixtureDigestV2(chain.CurrentCheckpointRaw)
	prepareDigest := fixtureDigestV2(chain.PrepareRaw)
	nextDigest := fixtureDigestV2(chain.NextCheckpointRaw)

	prepareState := mustStateFixtureV2(t, finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: testNamespaceV2, Sequence: 1, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: testZeroDigestV2, PendingStateSHA256: testZeroDigestV2,
	})
	exactPolicy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(
		finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
			PrincipalID: testPrincipalV2, AuthorizedStateNamespace: testNamespaceV2,
			AuthorizedPrincipalBindingSHA256: principalBinding, CurrentAuthorizationGeneration: 3,
			MinimumAnchorTrustSequence: chain.Trust.Sequence, MinimumStateSequence: 1,
			TrustRaw: chain.TrustRaw, TrustPin: chain.TrustPin,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryExactStoreAdmissionV2{
		state: prepareState, policy: exactPolicy,
		records: map[string]finalityanchorexactledgerv2.RecordV2{}, now: now,
	}
	exactEngine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: testPrincipalV2},
	)
	if err != nil {
		t.Fatal(err)
	}

	prepareEvidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: chain.Prepare.CurrentEpoch, CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256,
			NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
			HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
			PendingStateSHA256:   pendingState, TransitionOperation: testTransitionV2,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	prepareRequest := finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.admission.prepare", IdempotencyKey: "idem.admission.prepare",
		Operation:      finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: testNamespaceV2, PrincipalBindingSHA256: principalBinding,
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: currentDigest,
		ExpectedPendingPrepareSHA256: testZeroDigestV2,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               fixtureDigestV2(prepareEvidenceRaw), Evidence: prepareEvidenceRaw,
	}
	prepareRequestRaw := mustRequestFixtureV2(t, prepareRequest)
	prepareRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	prepareResponseRaw := mustResponseFixtureV2(t, finalityanchorexactresultv2.ResponseV2{
		Schema:    finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID: prepareRequest.RequestID, IdempotencyKey: prepareRequest.IdempotencyKey,
		Operation: prepareRequest.Operation, MutationRequestSHA256: prepareRequestDigest,
		Status:       finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64:       base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
		WitnessStateSequence: 2, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: prepareDigest,
	})
	prepareReceipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: testNamespaceV2,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: prepareRequest.RequestID, IdempotencyKey: prepareRequest.IdempotencyKey,
		MutationOperation: prepareRequest.Operation, TransitionOperation: testTransitionV2,
		MutationRequestSHA256: prepareRequestDigest, RequestEvidenceSchema: prepareRequest.EvidenceSchema,
		RequestEvidenceSHA256: prepareRequest.EvidenceSHA256,
		ArtifactType:          finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		BeforeStateSequence: 1, AfterStateSequence: 2,
		BeforeCurrentCheckpointSHA256:   currentDigest,
		BeforePendingPrepareSHA256:      testZeroDigestV2,
		BeforePendingStateSHA256:        testZeroDigestV2,
		AfterCurrentCheckpointSHA256:    currentDigest,
		AfterPendingPrepareSHA256:       prepareDigest,
		AfterPendingStateSHA256:         pendingState,
		AfterPendingTransitionOperation: testTransitionV2,
	}
	prepareOutcome, err := exactEngine.Execute(ctxBackgroundV2(), call, prepareRequestRaw,
		func(_ context.Context, _ finalityanchorexactledgerv2.StateV2, requestRaw []byte, signing finalityanchorexactledgerv2.SigningContextV2) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
			if !bytes.Equal(requestRaw, prepareRequestRaw) {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("prepare request drift")
			}
			startedAt, startErr := signing.StartedAtV2()
			if startErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, startErr
			}
			receipt := prepareReceipt
			receipt.CompletedAt = startedAt.Format(timeLayoutV2)
			receiptRaw, signErr := chain.SignExactResultReceipt(receipt)
			if signErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, signErr
			}
			return finalityanchorexactledgerv2.NewResultMaterialV2(
				finalityanchorexactledgerv2.ResultMaterialFieldsV2{
					CanonicalRequestRaw: prepareRequestRaw, CanonicalResponseRaw: prepareResponseRaw,
					SignedReceiptRaw: receiptRaw, ArtifactRaw: chain.PrepareRaw,
					BeforeCheckpointRaw: chain.CurrentCheckpointRaw,
				},
			)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	prepareRecord, err := prepareOutcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	preparedState := store.state

	finalizeEvidenceRaw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(
		finalityanchorexactresultv2.FinalizeEvidenceV2{
			Schema:                finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
			ExpectedPrepareSHA256: prepareDigest, PendingStateSHA256: pendingState,
			NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	finalizeRequest := finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.admission.finalize", IdempotencyKey: "idem.admission.finalize",
		Operation:      finalityanchorexactresultv2.OperationFinalize,
		StateNamespace: testNamespaceV2, PrincipalBindingSHA256: principalBinding,
		ExpectedStateSequence: 2, ExpectedCheckpointSHA256: currentDigest,
		ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSchema:               finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		EvidenceSHA256:               fixtureDigestV2(finalizeEvidenceRaw), Evidence: finalizeEvidenceRaw,
	}
	finalizeRequestRaw := mustRequestFixtureV2(t, finalizeRequest)
	finalizeRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(finalizeRequestRaw)
	finalizeResponseRaw := mustResponseFixtureV2(t, finalityanchorexactresultv2.ResponseV2{
		Schema:    finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID: finalizeRequest.RequestID, IdempotencyKey: finalizeRequest.IdempotencyKey,
		Operation: finalizeRequest.Operation, MutationRequestSHA256: finalizeRequestDigest,
		Status:       finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.CheckpointSchemaV1, ArtifactSHA256: nextDigest,
		ArtifactBase64:       base64.RawURLEncoding.EncodeToString(chain.NextCheckpointRaw),
		WitnessStateSequence: 3, CurrentCheckpointSHA256: nextDigest,
		PendingPrepareSHA256: testZeroDigestV2,
	})
	finalizeReceipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: testNamespaceV2,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: finalizeRequest.RequestID, IdempotencyKey: finalizeRequest.IdempotencyKey,
		MutationOperation: finalizeRequest.Operation, TransitionOperation: testTransitionV2,
		MutationRequestSHA256: finalizeRequestDigest, RequestEvidenceSchema: finalizeRequest.EvidenceSchema,
		RequestEvidenceSHA256: finalizeRequest.EvidenceSHA256,
		ArtifactType:          finalityflooranchor.CheckpointSchemaV1, ArtifactSHA256: nextDigest,
		BeforeStateSequence: 2, AfterStateSequence: 3,
		BeforeCurrentCheckpointSHA256:    currentDigest,
		BeforePendingPrepareSHA256:       prepareDigest,
		BeforePendingStateSHA256:         pendingState,
		BeforePendingTransitionOperation: testTransitionV2,
		AfterCurrentCheckpointSHA256:     nextDigest,
		AfterPendingPrepareSHA256:        testZeroDigestV2,
		AfterPendingStateSHA256:          testZeroDigestV2,
	}
	finalizeOutcome, err := exactEngine.Execute(ctxBackgroundV2(), call, finalizeRequestRaw,
		func(_ context.Context, _ finalityanchorexactledgerv2.StateV2, requestRaw []byte, signing finalityanchorexactledgerv2.SigningContextV2) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
			if !bytes.Equal(requestRaw, finalizeRequestRaw) {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("finalize request drift")
			}
			startedAt, startErr := signing.StartedAtV2()
			if startErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, startErr
			}
			receipt := finalizeReceipt
			receipt.CompletedAt = startedAt.Format(timeLayoutV2)
			receiptRaw, signErr := chain.SignExactResultReceipt(receipt)
			if signErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, signErr
			}
			return finalityanchorexactledgerv2.NewResultMaterialV2(
				finalityanchorexactledgerv2.ResultMaterialFieldsV2{
					CanonicalRequestRaw: finalizeRequestRaw, CanonicalResponseRaw: finalizeResponseRaw,
					SignedReceiptRaw: receiptRaw, ArtifactRaw: chain.NextCheckpointRaw,
					BeforeCheckpointRaw: chain.CurrentCheckpointRaw, BeforePrepareRaw: chain.PrepareRaw,
				},
			)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	finalizeRecord, err := finalizeOutcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	finalState := store.state
	policy, err := NewProtectedPolicyV2(ProtectedPolicyFieldsV2{
		PrincipalID: testPrincipalV2, AuthorizedStateNamespace: testNamespaceV2,
		AuthorizedPrincipalBindingSHA256: principalBinding,
		WitnessEndpointPolicySHA256:      testWitnessEndpointPolicyV2,
		CurrentPolicyRevision:            testPolicyRevisionV2, CurrentAuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: chain.Trust.Sequence, MinimumStateSequence: 1,
		TrustRaw: chain.TrustRaw, TrustPin: chain.TrustPin,
	})
	if err != nil {
		t.Fatal(err)
	}
	validThrough, err := time.Parse(timeLayoutV2, chain.Prepare.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	return admissionFixtureV2{
		now: now, validThrough: validThrough, trustRaw: cloneBytesV2(chain.TrustRaw), trustPin: chain.TrustPin,
		principalBinding: principalBinding, prepareState: prepareState, preparedState: preparedState,
		finalState: finalState, prepareRecord: prepareRecord, finalizeRecord: finalizeRecord,
		prepareRequestRaw: cloneBytesV2(prepareRequestRaw), finalizeRequestRaw: cloneBytesV2(finalizeRequestRaw),
		prepareArtifact: cloneBytesV2(chain.PrepareRaw), finalArtifact: cloneBytesV2(chain.NextCheckpointRaw),
		policy: policy,
	}
}

func mustStateFixtureV2(t *testing.T, fields finalityanchorexactledgerv2.StateFieldsV2) finalityanchorexactledgerv2.StateV2 {
	t.Helper()
	state, err := finalityanchorexactledgerv2.NewStateV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func mustRequestFixtureV2(t *testing.T, request finalityanchorexactresultv2.RequestV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustResponseFixtureV2(t *testing.T, response finalityanchorexactresultv2.ResponseV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalResponseV2(response)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixtureDigestV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func ctxBackgroundV2() context.Context { return context.Background() }
