package finalityanchorwitnessfixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const consumptionFixtureTimeLayoutV2 = "2006-01-02T15:04:05.000000Z"

type consumptionRecordStoreFixtureV2 struct {
	state  finalityanchorexactledgerv2.StateV2
	policy finalityanchorexactledgerv2.ProtectedVerificationV2
	now    time.Time
	record finalityanchorexactledgerv2.RecordV2
}

type consumptionRecordTxFixtureV2 struct {
	store *consumptionRecordStoreFixtureV2
}

func (store *consumptionRecordStoreFixtureV2) WithLinearizableKeyTransaction(
	_ context.Context,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	return fn(&consumptionRecordTxFixtureV2{store: store})
}

func (tx *consumptionRecordTxFixtureV2) LoadProtectedVerificationForShare(
	context.Context,
	finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.store.policy, nil
}

func (tx *consumptionRecordTxFixtureV2) ProtectedNow(context.Context) (time.Time, error) {
	return tx.store.now, nil
}

func (*consumptionRecordTxFixtureV2) LookupSlot(
	context.Context,
	finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	return finalityanchorexactledgerv2.MissingSlotV2(), nil
}

func (*consumptionRecordTxFixtureV2) ReserveMissingKey(
	context.Context,
	finalityanchorexactledgerv2.KeyV2,
) error {
	return nil
}

func (tx *consumptionRecordTxFixtureV2) LoadStateForUpdate(
	context.Context,
	string,
) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.store.state, nil
}

func (*consumptionRecordTxFixtureV2) AssertStateVersionAncestor(
	context.Context,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
) error {
	return finalityanchorexactledgerv2.ErrStoreInvariant
}

func (tx *consumptionRecordTxFixtureV2) Publish(
	_ context.Context,
	_ finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	_ finalityanchorexactledgerv2.TransitionV2,
) error {
	tx.store.state = after
	tx.store.record = record
	return nil
}

func StoredConsumptionV2(t *testing.T, suffix string) (
	finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) {
	return StoredConsumptionInNamespaceV2(t, suffix, "floor.primary")
}

// StoredConsumptionInNamespaceV2 creates a fully signed, internally exact
// consumption fixture on an independent state chain. It is intended for real
// PostgreSQL tests that must coexist under the global after-state uniqueness
// constraint without deleting permanent consumption evidence.
func StoredConsumptionInNamespaceV2(t *testing.T, suffix, stateNamespace string) (
	finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) {
	t.Helper()
	now := time.Date(2026, 8, 10, 2, 0, 0, 0, time.UTC)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	principalID := "principal.candidate"
	principalBinding := digestFixtureV2([]byte("fence-consumption-principal-binding"))
	pendingState := digestFixtureV2([]byte("fence-consumption-pending-state"))
	currentDigest := digestFixtureV2(chain.CurrentCheckpointRaw)
	prepareDigest := digestFixtureV2(chain.PrepareRaw)
	zeroDigest := string(bytes.Repeat([]byte{'0'}, 64))

	before, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: stateNamespace, Sequence: 1,
		CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256:    zeroDigest,
		PendingStateSHA256:      zeroDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(
		finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
			PrincipalID: principalID, AuthorizedStateNamespace: stateNamespace,
			AuthorizedPrincipalBindingSHA256: principalBinding,
			CurrentAuthorizationGeneration:   3,
			MinimumAnchorTrustSequence:       chain.Trust.Sequence,
			MinimumStateSequence:             1,
			TrustRaw:                         chain.TrustRaw,
			TrustPin:                         chain.TrustPin,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	evidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: chain.Prepare.CurrentEpoch, CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256,
			NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
			HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
			PendingStateSHA256:   pendingState, TransitionOperation: "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	request := finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.fence." + suffix, IdempotencyKey: "idem.fence." + suffix,
		Operation: finalityanchorexactresultv2.OperationPrepare, StateNamespace: stateNamespace,
		PrincipalBindingSHA256: principalBinding, ExpectedStateSequence: 1,
		ExpectedCheckpointSHA256: currentDigest, ExpectedPendingPrepareSHA256: zeroDigest,
		EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: digestFixtureV2(evidenceRaw), Evidence: evidenceRaw,
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(
		finalityanchorexactresultv2.ResponseV2{
			Schema:    finalityanchorexactresultv2.ResponseSchemaV2,
			RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
			Operation: request.Operation, MutationRequestSHA256: requestDigest,
			Status:       finalityanchorexactresultv2.StatusOK,
			ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
			ArtifactBase64:       base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
			WitnessStateSequence: 2, CurrentCheckpointSHA256: currentDigest,
			PendingPrepareSHA256: prepareDigest,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: stateNamespace,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		MutationOperation: request.Operation, TransitionOperation: "commit-bundle",
		MutationRequestSHA256: requestDigest, RequestEvidenceSchema: request.EvidenceSchema,
		RequestEvidenceSHA256: request.EvidenceSHA256,
		ArtifactType:          finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		BeforeStateSequence: 1, AfterStateSequence: 2,
		BeforeCurrentCheckpointSHA256: currentDigest,
		BeforePendingPrepareSHA256:    zeroDigest, BeforePendingStateSHA256: zeroDigest,
		AfterCurrentCheckpointSHA256: currentDigest,
		AfterPendingPrepareSHA256:    prepareDigest, AfterPendingStateSHA256: pendingState,
		AfterPendingTransitionOperation: "commit-bundle",
	}
	store := &consumptionRecordStoreFixtureV2{state: before, policy: policy, now: now}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := engine.Execute(
		context.Background(), call, requestRaw,
		func(
			_ context.Context,
			_ finalityanchorexactledgerv2.StateV2,
			loadedRequestRaw []byte,
			signing finalityanchorexactledgerv2.SigningContextV2,
		) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
			if !bytes.Equal(loadedRequestRaw, requestRaw) {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
			}
			startedAt, startErr := signing.StartedAtV2()
			if startErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, startErr
			}
			receipt.CompletedAt = startedAt.Format(consumptionFixtureTimeLayoutV2)
			receiptRaw, signErr := chain.SignExactResultReceipt(receipt)
			if signErr != nil {
				return finalityanchorexactledgerv2.ResultMaterialV2{}, signErr
			}
			return finalityanchorexactledgerv2.NewResultMaterialV2(
				finalityanchorexactledgerv2.ResultMaterialFieldsV2{
					CanonicalRequestRaw: requestRaw, CanonicalResponseRaw: responseRaw,
					SignedReceiptRaw: receiptRaw, ArtifactRaw: chain.PrepareRaw,
					BeforeCheckpointRaw: chain.CurrentCheckpointRaw,
				},
			)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	record, err := outcome.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, _ := record.CanonicalCopyV2()
	recordSHA, _ := record.SHA256V2()
	inputs, _ := record.VerificationInputsV2()
	beforeRaw, _ := inputs.BeforeStateCopyV2()
	afterRaw, _ := inputs.AfterStateCopyV2()
	parsedBefore, _ := finalityanchorexactledgerv2.ParseCanonicalStateV2(beforeRaw)
	parsedAfter, _ := finalityanchorexactledgerv2.ParseCanonicalStateV2(afterRaw)
	beforeSHA, _ := parsedBefore.SHA256V2()
	afterSHA, _ := parsedAfter.SHA256V2()

	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: digestFixtureV2([]byte("durable-fence-" + suffix)),
		IntentID:            "intent.fence." + suffix, EffectID: digestFixtureV2([]byte("effect-fence-" + suffix)),
		PrincipalID: principalID, WitnessNamespace: stateNamespace,
		Operation: request.Operation, IdempotencyKey: request.IdempotencyKey,
		MutationRequestSHA256:         requestDigest,
		WitnessEndpointManifestSHA256: digestFixtureV2([]byte("manifest-fence-" + suffix)),
		WitnessPolicyRevision:         9,
	}
	outboxRaw := []byte("fence-consumption-outbox:" + suffix)
	storedFields := finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2{
		Schema:   finalityanchorwitnessadmissionv2.StoredConsumptionSchemaV2,
		IntentID: selector.IntentID, DurableIntentSHA256: selector.DurableIntentSHA256,
		IntentSHA256: digestFixtureV2([]byte("locked-consumption-intent-" + suffix)),
		EffectID:     selector.EffectID, PrincipalID: principalID, StateNamespace: stateNamespace,
		Operation: request.Operation, IdempotencyKey: request.IdempotencyKey,
		MutationRequestSHA256:       requestDigest,
		WitnessEndpointPolicySHA256: digestFixtureV2([]byte("current-witness-policy")),
		WitnessPolicyRevision:       selector.WitnessPolicyRevision,
		RecordRaw:                   recordRaw, RecordSHA256: recordSHA,
		BeforeStateRaw: beforeRaw, BeforeStateSHA256: beforeSHA,
		AfterStateRaw: afterRaw, AfterStateSHA256: afterSHA,
		OutboxID: "outbox.fence." + suffix, OutboxIntentID: selector.IntentID,
		OutboxEffectID: selector.EffectID, OutboxRecordSHA256: recordSHA,
		OutboxPolicyRevision:    selector.WitnessPolicyRevision,
		OutboxBeforeStateSHA256: beforeSHA, OutboxAfterStateSHA256: afterSHA,
		OutboxPayloadRaw: outboxRaw, OutboxPayloadSHA256: digestFixtureV2(outboxRaw),
		VerifiedAt:   now.Format(consumptionFixtureTimeLayoutV2),
		ValidThrough: now.Add(time.Minute).Format(consumptionFixtureTimeLayoutV2),
		AdmittedAt:   now.Add(time.Microsecond).Format(consumptionFixtureTimeLayoutV2),
	}
	storedFields.OutcomeSHA256, err = finalityanchorwitnessadmissionv2.StoredConsumptionOutcomeSHA256V2(storedFields)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(storedFields)
	if err != nil {
		t.Fatal(err)
	}
	return selector, stored
}

func RebuildStoredConsumptionV2(
	t *testing.T,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	mutate func(*finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2),
) finalityanchorwitnessadmissionv2.StoredConsumptionV2 {
	t.Helper()
	fields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	record, err := stored.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	before, err := stored.BeforeStateV2()
	if err != nil {
		t.Fatal(err)
	}
	after, err := stored.AfterStateV2()
	if err != nil {
		t.Fatal(err)
	}
	fields.RecordRaw, _ = record.CanonicalCopyV2()
	fields.BeforeStateRaw, _ = before.CanonicalCopyV2()
	fields.AfterStateRaw, _ = after.CanonicalCopyV2()
	fields.OutboxPayloadRaw, err = stored.OutboxPayloadCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	mutate(&fields)
	fields.OutcomeSHA256 = ""
	fields.OutcomeSHA256, err = finalityanchorwitnessadmissionv2.StoredConsumptionOutcomeSHA256V2(fields)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

var _ finalityanchorexactledgerv2.TransactionalStoreV2 = (*consumptionRecordStoreFixtureV2)(nil)
var _ finalityanchorexactledgerv2.TransactionV2 = (*consumptionRecordTxFixtureV2)(nil)

func digestFixtureV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}
