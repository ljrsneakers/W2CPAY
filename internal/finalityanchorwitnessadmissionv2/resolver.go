package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"context"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

func NewConsumptionResolverV2(store ConsumptionResolverStoreV2) (*ConsumptionResolverV2, error) {
	if store == nil {
		return nil, failV2(FailureInternalV2)
	}
	return &ConsumptionResolverV2{store: store}, nil
}

// ResolveConsumption opens one fresh, independent local transaction and uses
// the same exact KeyV2 barrier as Admit. Callers recovering an unknown Admit
// MUST supply a fresh service context; this method never inherits, revives, or
// ignores cancellation from an earlier request.
func (resolver *ConsumptionResolverV2) ResolveConsumption(
	ctx context.Context,
	handle IntentHandleV2,
	expected ExpectedConsumptionV2,
) ConsumptionResolutionV2 {
	if resolver == nil || resolver.store == nil || ctx == nil || ctx.Err() != nil {
		return newConsumptionResolutionV2(ResolutionUnavailableV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
	}
	intentID, handleErr := handle.IntentIDV2()
	expectedIdentity, expectedRecord, expectedErr := expected.snapshotV2()
	key, keyErr := expectedRecord.KeyV2()
	if handleErr != nil || expectedErr != nil || keyErr != nil {
		return newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
	}

	resolution := ConsumptionResolutionV2{}
	err := resolver.store.WithLinearizableConsumptionResolution(ctx, handle, key, func(tx ConsumptionResolutionTransactionV2) error {
		if tx == nil {
			resolution = newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
			return nil
		}
		locked, loadErr := tx.LoadExistingIntentAndEffectForUpdate(ctx, handle)
		if loadErr != nil {
			return loadErr
		}
		intent, requestRaw, observedRecord, intentErr := locked.snapshotV2()
		intentSHA, intentSHAErr := locked.SHA256V2()
		observedIdentity, observedRaw, observedErr := consumptionRecordIdentityFromRecordV2(observedRecord)
		expectedRaw, expectedRawErr := expectedRecord.CanonicalCopyV2()
		if intentErr != nil || intentSHAErr != nil || observedErr != nil || expectedRawErr != nil ||
			intent.IntentID != intentID || intent.PrincipalID != expectedIdentity.PrincipalID ||
			intent.StateNamespace != expectedIdentity.StateNamespace || intent.Operation != expectedIdentity.Operation ||
			intent.IdempotencyKey != expectedIdentity.IdempotencyKey ||
			!constantStringV2(intent.MutationRequestSHA256, expectedIdentity.MutationRequestSHA256) ||
			!constantStringV2(intent.ObservedRecordSHA256, expectedIdentity.RecordSHA256) ||
			observedIdentity != expectedIdentity || !bytes.Equal(observedRaw, expectedRaw) {
			resolution = newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
			return nil
		}
		inputs, inputsErr := observedRecord.VerificationInputsV2()
		observedRequestRaw, observedRequestErr := inputs.CanonicalRequestCopyV2()
		if inputsErr != nil || observedRequestErr != nil || !bytes.Equal(requestRaw, observedRequestRaw) {
			resolution = newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
			return nil
		}

		stored, storedErr := tx.LoadExactConsumptionForUpdate(ctx, locked)
		if storedErr != nil {
			if storedErr == ErrConsumptionAbsentV2 && intent.Phase == IntentPhaseResolveOnlyV2 {
				resolution = newConsumptionResolutionV2(ResolutionRolledBackResolveOnlyV2, observedRecord, StoredConsumptionV2{})
				return nil
			}
			return storedErr
		}
		// The durable intent row is immutable and remains RESOLVE_ONLY. Exact
		// consumption is established only by the complete permanent-facts join
		// returned above; a synthetic CONSUMED intent would change its seal and
		// no longer match the lock identity persisted by ConsumeVerified.
		if intent.Phase != IntentPhaseResolveOnlyV2 {
			resolution = newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
			return nil
		}
		storedFields, storedRecord, _, _, storedSnapshotErr := stored.snapshotV2()
		storedIdentity, storedRaw, storedIdentityErr := consumptionRecordIdentityFromRecordV2(storedRecord)
		if storedSnapshotErr != nil || storedIdentityErr != nil || storedIdentity != expectedIdentity ||
			!bytes.Equal(storedRaw, expectedRaw) || storedFields.IntentID != intent.IntentID ||
			storedFields.EffectID != intent.EffectID || storedFields.PrincipalID != intent.PrincipalID ||
			storedFields.StateNamespace != intent.StateNamespace || storedFields.Operation != intent.Operation ||
			storedFields.IdempotencyKey != intent.IdempotencyKey ||
			!constantStringV2(storedFields.DurableIntentSHA256, intent.DurableIntentSHA256) ||
			!constantStringV2(storedFields.MutationRequestSHA256, intent.MutationRequestSHA256) ||
			!constantStringV2(storedFields.WitnessEndpointPolicySHA256, intent.WitnessEndpointPolicySHA256) ||
			storedFields.WitnessPolicyRevision != intent.WitnessPolicyRevision ||
			!constantStringV2(storedFields.IntentSHA256, intentSHA) ||
			!constantStringV2(storedFields.RecordSHA256, intent.ObservedRecordSHA256) {
			resolution = newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
			return nil
		}
		resolution = newConsumptionResolutionV2(ResolutionExactConsumedV2, finalityanchorexactledgerv2.RecordV2{}, stored)
		return nil
	})
	if err != nil {
		return newConsumptionResolutionV2(resolutionStatusForErrorV2(err), finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
	}
	if _, statusErr := resolution.StatusV2(); statusErr != nil {
		return newConsumptionResolutionV2(ResolutionConflictManualV2, finalityanchorexactledgerv2.RecordV2{}, StoredConsumptionV2{})
	}
	return resolution
}

func resolutionStatusForErrorV2(err error) ConsumptionResolutionStatusV2 {
	switch {
	case errors.Is(err, ErrCommitUnknownV2), errors.Is(err, ErrConsumptionResolutionUnknownV2):
		return ResolutionUnknownV2
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrPreCommitUnavailableV2):
		return ResolutionUnavailableV2
	default:
		return ResolutionConflictManualV2
	}
}
