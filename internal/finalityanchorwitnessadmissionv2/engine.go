package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

func NewEngineV2(store TransactionalStoreV2) (*EngineV2, error) {
	if store == nil {
		return nil, failV2(FailureInternalV2)
	}
	return &EngineV2{store: store}, nil
}

// Admit accepts one immutable locator plus one immutable Record. The locator
// carries no authority; all intent, policy, state, and time facts are loaded
// after the Store opens the transaction. There is no Record-only admission
// path. The Store callback and consumer are each invoked once and never retried.
func (engine *EngineV2) Admit(
	ctx context.Context,
	handle IntentHandleV2,
	record finalityanchorexactledgerv2.RecordV2,
) error {
	if engine == nil || engine.store == nil || ctx == nil || ctx.Err() != nil {
		return failV2(FailureUnavailableV2)
	}
	key, err := record.KeyV2()
	if err != nil {
		return failV2(FailureCanonicalV2)
	}
	keyFields, err := key.FieldsV2()
	if err != nil {
		return failV2(FailureCanonicalV2)
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		return failV2(FailureCanonicalV2)
	}
	recordDigest, err := record.SHA256V2()
	if err != nil {
		return failV2(FailureCanonicalV2)
	}
	inputs, err := snapshotRecordInputsV2(record)
	if err != nil {
		return err
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(inputs.requestRaw)
	if err != nil || request.IdempotencyKey != keyFields.IdempotencyKey {
		return failV2(FailureCanonicalV2)
	}
	intentID, err := handle.IntentIDV2()
	if err != nil {
		return failV2(FailureIntentV2)
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(inputs.requestRaw)
	if err != nil {
		return failV2(FailureCanonicalV2)
	}

	err = engine.store.WithLinearizableAdmissionTransaction(ctx, handle, key, func(tx TransactionV2) error {
		if tx == nil {
			return failV2(FailureInternalV2)
		}
		intentValue, intentLoadErr := tx.LoadResolveOnlyIntentForUpdate(ctx, handle)
		if intentLoadErr != nil {
			return classifyStoreErrorV2(intentLoadErr, FailureInternalV2)
		}
		intent, intentRequestRaw, intentErr := intentValue.snapshotV2()
		observedRecord, observedErr := intentValue.observedRecordV2()
		observedRaw, observedRawErr := observedRecord.CanonicalCopyV2()
		if intentErr != nil || intent.IntentID != intentID || intent.Phase != IntentPhaseResolveOnlyV2 ||
			observedErr != nil || observedRawErr != nil ||
			intent.PrincipalID != keyFields.PrincipalID || intent.StateNamespace != request.StateNamespace ||
			intent.Operation != request.Operation || intent.IdempotencyKey != request.IdempotencyKey ||
			!constantStringV2(intent.MutationRequestSHA256, requestDigest) ||
			!constantStringV2(intent.ObservedRecordSHA256, recordDigest) ||
			!bytes.Equal(intentRequestRaw, inputs.requestRaw) || !bytes.Equal(observedRaw, recordRaw) {
			return failV2(FailureIntentV2)
		}
		policyValue, loadErr := tx.LoadProtectedPolicyForAdmission(ctx)
		if loadErr != nil {
			return classifyStoreErrorV2(loadErr, FailureInternalV2)
		}
		policy, trustRaw, policyErr := policyValue.snapshotV2()
		if policyErr != nil {
			return failV2(FailurePolicyV2)
		}
		if keyFields.PrincipalID != policy.PrincipalID ||
			request.StateNamespace != policy.AuthorizedStateNamespace ||
			!constantStringV2(request.PrincipalBindingSHA256, policy.AuthorizedPrincipalBindingSHA256) ||
			!constantStringV2(intent.WitnessEndpointPolicySHA256, policy.WitnessEndpointPolicySHA256) ||
			intent.WitnessPolicyRevision != policy.CurrentPolicyRevision {
			return failV2(FailureBindingV2)
		}

		current, stateErr := tx.LoadCurrentStateForUpdate(ctx, request.StateNamespace)
		if stateErr != nil {
			return classifyStoreErrorV2(stateErr, FailureInternalV2)
		}
		currentFields, stateErr := current.FieldsV2()
		if stateErr != nil {
			return failV2(FailureInternalV2)
		}
		if currentFields.StateNamespace != policy.AuthorizedStateNamespace ||
			currentFields.Sequence < policy.MinimumStateSequence ||
			request.ExpectedStateSequence != currentFields.Sequence ||
			!constantStringV2(request.ExpectedCheckpointSHA256, currentFields.CurrentCheckpointSHA256) ||
			!constantStringV2(request.ExpectedPendingPrepareSHA256, currentFields.PendingPrepareSHA256) {
			return failV2(FailureBindingV2)
		}
		audience, audienceErr := audienceForCurrentStateV2(request, currentFields, policy, inputs.prepareRaw)
		if audienceErr != nil {
			return audienceErr
		}

		startNow, clockErr := protectedNowV2(ctx, tx)
		if clockErr != nil {
			return clockErr
		}
		if _, verifyErr := verifyAtAdmissionV2(inputs, trustRaw, policy.TrustPin, audience, request.Operation, startNow); verifyErr != nil {
			return verifyErr
		}

		completionNow, clockErr := protectedNowV2(ctx, tx)
		if clockErr != nil || completionNow.Before(startNow) {
			return failV2(FailureTimeV2)
		}
		verified, verifyErr := verifyAtAdmissionV2(
			inputs, trustRaw, policy.TrustPin, audience, request.Operation, completionNow,
		)
		if verifyErr != nil {
			return verifyErr
		}
		admission, admissionErr := bindVerifiedAdmissionV2(
			record, intentValue, verified, inputs.artifactRaw, current, currentFields, policy, request, completionNow,
		)
		if admissionErr != nil {
			return admissionErr
		}
		if consumeErr := tx.ConsumeVerified(ctx, admission); consumeErr != nil {
			return classifyStoreErrorV2(consumeErr, FailureInternalV2)
		}
		return nil
	})
	if err == nil {
		return nil
	}
	return classifyStoreErrorV2(err, FailureInternalV2)
}

func classifyStoreErrorV2(err error, fallback FailureClassV2) error {
	// Commit ambiguity dominates every joined/wrapped callback error. Once the
	// backend says commit may have succeeded, no local failure can prove rollback.
	if errors.Is(err, ErrCommitUnknownV2) {
		return failV2(FailureUnknownCommitV2)
	}
	var failure *FailureV2
	if errors.As(err, &failure) && failure != nil {
		return failure
	}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrPreCommitUnavailableV2):
		return failV2(FailureUnavailableV2)
	case errors.Is(err, ErrIntentNotFoundV2), errors.Is(err, ErrIntentConflictV2),
		errors.Is(err, ErrIntentAlreadyConsumedV2), errors.Is(err, ErrEffectAlreadyConsumedV2):
		return failV2(FailureIntentV2)
	case errors.Is(err, ErrStateCASConflictV2):
		return failV2(FailureBindingV2)
	case errors.Is(err, ErrAdmissionWindowExpiredV2), errors.Is(err, ErrConsumeClockRollbackV2):
		return failV2(FailureTimeV2)
	case errors.Is(err, ErrConsumerRejectedV2):
		return failV2(FailureConsumerV2)
	case errors.Is(err, ErrStoreInvariantV2):
		return failV2(FailureInternalV2)
	default:
		return failV2(fallback)
	}
}

type recordInputsV2 struct {
	requestRaw    []byte
	responseRaw   []byte
	receiptRaw    []byte
	artifactRaw   []byte
	checkpointRaw []byte
	prepareRaw    []byte
}

func snapshotRecordInputsV2(record finalityanchorexactledgerv2.RecordV2) (recordInputsV2, error) {
	inputs, err := record.VerificationInputsV2()
	if err != nil {
		return recordInputsV2{}, failV2(FailureCanonicalV2)
	}
	requestRaw, requestErr := inputs.CanonicalRequestCopyV2()
	responseRaw, responseErr := inputs.CanonicalResponseCopyV2()
	receiptRaw, receiptErr := inputs.SignedReceiptCopyV2()
	artifactRaw, artifactErr := inputs.ArtifactCopyV2()
	checkpointRaw, checkpointErr := inputs.BeforeCheckpointCopyV2()
	prepareRaw, prepareErr := inputs.BeforePrepareCopyV2()
	if requestErr != nil || responseErr != nil || receiptErr != nil || artifactErr != nil || checkpointErr != nil || prepareErr != nil {
		return recordInputsV2{}, failV2(FailureCanonicalV2)
	}
	return recordInputsV2{
		requestRaw: requestRaw, responseRaw: responseRaw, receiptRaw: receiptRaw,
		artifactRaw: artifactRaw, checkpointRaw: checkpointRaw, prepareRaw: prepareRaw,
	}, nil
}

func audienceForCurrentStateV2(
	request finalityanchorexactresultv2.RequestV2,
	current finalityanchorexactledgerv2.StateFieldsV2,
	policy ProtectedPolicyFieldsV2,
	prepareRaw []byte,
) (finalityanchorsignedresultv2.AudienceV2, error) {
	audience := finalityanchorsignedresultv2.AudienceV2{
		StateNamespace: request.StateNamespace, PrincipalBindingSHA256: policy.AuthorizedPrincipalBindingSHA256,
		AuthorizationGeneration:    policy.CurrentAuthorizationGeneration,
		MinimumAnchorTrustSequence: policy.MinimumAnchorTrustSequence,
		BeforeStateSequence:        current.Sequence, BeforeCurrentCheckpointSHA256: current.CurrentCheckpointSHA256,
		BeforePendingPrepareSHA256:       current.PendingPrepareSHA256,
		BeforePendingStateSHA256:         current.PendingStateSHA256,
		BeforePendingTransitionOperation: current.PendingTransitionOperation,
	}
	switch request.Operation {
	case finalityanchorexactresultv2.OperationPrepare:
		evidence, err := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(request.Evidence)
		if err != nil || len(prepareRaw) != 0 || current.PendingPrepareSHA256 != zeroDigestV2 ||
			current.PendingStateSHA256 != zeroDigestV2 || current.PendingTransitionOperation != "" {
			return finalityanchorsignedresultv2.AudienceV2{}, failV2(FailureBindingV2)
		}
		audience.AfterPendingStateSHA256 = evidence.PendingStateSHA256
		audience.AfterPendingTransitionOperation = evidence.TransitionOperation
		audience.TransitionOperation = evidence.TransitionOperation
	case finalityanchorexactresultv2.OperationFinalize:
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(request.Evidence)
		prepare, prepareErr := finalityflooranchor.ParseCanonicalPrepareV1(prepareRaw)
		if evidenceErr != nil || prepareErr != nil || current.PendingPrepareSHA256 == zeroDigestV2 ||
			current.PendingStateSHA256 == zeroDigestV2 || current.PendingTransitionOperation == "" ||
			!constantStringV2(evidence.ExpectedPrepareSHA256, current.PendingPrepareSHA256) ||
			!constantStringV2(evidence.PendingStateSHA256, current.PendingStateSHA256) ||
			prepare.Operation != current.PendingTransitionOperation {
			return finalityanchorsignedresultv2.AudienceV2{}, failV2(FailureBindingV2)
		}
		audience.AfterPendingStateSHA256 = zeroDigestV2
		audience.TransitionOperation = current.PendingTransitionOperation
	default:
		return finalityanchorsignedresultv2.AudienceV2{}, failV2(FailureCanonicalV2)
	}
	return audience, nil
}

func protectedNowV2(ctx context.Context, tx TransactionV2) (time.Time, error) {
	observed, err := tx.ProtectedNow(ctx)
	if err != nil {
		return time.Time{}, classifyStoreErrorV2(err, FailureInternalV2)
	}
	if observed.IsZero() {
		return time.Time{}, failV2(FailureTimeV2)
	}
	return observed.UTC().Truncate(time.Microsecond), nil
}

func verifyAtAdmissionV2(
	inputs recordInputsV2,
	trustRaw []byte,
	trustPin string,
	audience finalityanchorsignedresultv2.AudienceV2,
	operation string,
	now time.Time,
) (finalityanchorsignedresultv2.VerifiedExactResultV2, error) {
	var (
		verified finalityanchorsignedresultv2.VerifiedExactResultV2
		err      error
	)
	if operation == finalityanchorexactresultv2.OperationPrepare {
		verified, err = finalityanchorsignedresultv2.VerifyPrepareExactResultAtAdmissionV2(
			trustRaw, inputs.checkpointRaw, inputs.requestRaw, inputs.responseRaw, inputs.receiptRaw,
			trustPin, audience, now,
		)
	} else if operation == finalityanchorexactresultv2.OperationFinalize {
		verified, err = finalityanchorsignedresultv2.VerifyFinalizeExactResultAtAdmissionV2(
			trustRaw, inputs.checkpointRaw, inputs.prepareRaw, inputs.requestRaw, inputs.responseRaw,
			inputs.receiptRaw, trustPin, audience, now,
		)
	} else {
		return finalityanchorsignedresultv2.VerifiedExactResultV2{}, failV2(FailureCanonicalV2)
	}
	if err != nil {
		if finalityanchorsignedresultv2.ClassOf(err) == finalityanchorsignedresultv2.FailureTime {
			return finalityanchorsignedresultv2.VerifiedExactResultV2{}, failV2(FailureTimeV2)
		}
		return finalityanchorsignedresultv2.VerifiedExactResultV2{}, failV2(FailureVerificationV2)
	}
	return verified, nil
}

func bindVerifiedAdmissionV2(
	record finalityanchorexactledgerv2.RecordV2,
	intent ResolveOnlyIntentV2,
	verified finalityanchorsignedresultv2.VerifiedExactResultV2,
	recordArtifact []byte,
	current finalityanchorexactledgerv2.StateV2,
	currentFields finalityanchorexactledgerv2.StateFieldsV2,
	policy ProtectedPolicyFieldsV2,
	request finalityanchorexactresultv2.RequestV2,
	verificationCompletedAt time.Time,
) (VerifiedAdmissionV2, error) {
	claims, err := verified.ClaimsV2()
	if err != nil {
		return VerifiedAdmissionV2{}, failV2(FailureVerificationV2)
	}
	artifact, err := verified.ArtifactCopyV2()
	validThrough, validThroughOK := parseTimeV2(claims.ValidThrough)
	if err != nil || !validThroughOK || !verificationCompletedAt.Before(validThrough) ||
		!bytes.Equal(artifact, recordArtifact) ||
		claims.StateNamespace != currentFields.StateNamespace ||
		!constantStringV2(claims.PrincipalBindingSHA256, policy.AuthorizedPrincipalBindingSHA256) ||
		claims.AuthorizationGeneration != policy.CurrentAuthorizationGeneration ||
		claims.VerifiedMinimumTrustSequence != policy.MinimumAnchorTrustSequence ||
		claims.MutationOperation != request.Operation || claims.IdempotencyKey != request.IdempotencyKey ||
		claims.BeforeStateSequence != currentFields.Sequence ||
		!constantStringV2(claims.BeforeCurrentCheckpointSHA256, currentFields.CurrentCheckpointSHA256) ||
		!constantStringV2(claims.BeforePendingPrepareSHA256, currentFields.PendingPrepareSHA256) ||
		!constantStringV2(claims.BeforePendingStateSHA256, currentFields.PendingStateSHA256) ||
		claims.BeforePendingTransitionOperation != currentFields.PendingTransitionOperation {
		return VerifiedAdmissionV2{}, failV2(FailureBindingV2)
	}
	after, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: claims.StateNamespace, Sequence: claims.AfterStateSequence,
		CurrentCheckpointSHA256:    claims.AfterCurrentCheckpointSHA256,
		PendingPrepareSHA256:       claims.AfterPendingPrepareSHA256,
		PendingStateSHA256:         claims.AfterPendingStateSHA256,
		PendingTransitionOperation: claims.AfterPendingTransitionOperation,
	})
	if err != nil {
		return VerifiedAdmissionV2{}, failV2(FailureBindingV2)
	}
	return newVerifiedAdmissionV2(
		record, intent, verified, current, after, verificationCompletedAt, policy.CurrentPolicyRevision,
	)
}
