package finalityanchorexactledgerv2

import (
	"bytes"
	"context"
	"errors"
	"math"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

var errRollbackConflictV2 = errors.New("finality exact ledger v2 rollback conflict outcome")

// EngineV2 contains no lock and no mutable ledger state. All serialization,
// crash atomicity, durability, and commit-decision authority belong to the
// TransactionalStoreV2 implementation.
type EngineV2 struct{ store TransactionalStoreV2 }

func NewEngineV2(store TransactionalStoreV2) (*EngineV2, error) {
	if store == nil {
		return nil, fail(FailureInternal)
	}
	return &EngineV2{store: store}, nil
}

// Execute creates at most one transition for the canonical request. The
// factory runs only for a transactionally reserved missing key and while the
// authoritative state lock is held. Returning OutcomeAppliedV2 means the Store
// reported a known synchronous commit. OutcomeUnavailableV2 is an unknown
// commit decision and MUST be followed by Resolve; Execute must not be retried
// blindly.
func (engine *EngineV2) Execute(
	ctx context.Context,
	authenticated AuthenticatedCallV2,
	canonicalRequest []byte,
	factory ResultFactoryV2,
) (ResolveOutcomeV2, error) {
	if engine == nil || engine.store == nil || ctx == nil {
		return ResolveOutcomeV2{}, fail(FailureInternal)
	}
	requestRaw := cloneBytesV2(canonicalRequest)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		return ResolveOutcomeV2{}, fail(FailureCanonical)
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		return ResolveOutcomeV2{}, fail(FailureCanonical)
	}
	call, err := authenticated.snapshotV2()
	if err != nil {
		return ResolveOutcomeV2{}, err
	}
	key, err := NewKeyV2(KeyFieldsV2{PrincipalID: call.PrincipalID, IdempotencyKey: request.IdempotencyKey})
	if err != nil {
		return ResolveOutcomeV2{}, err
	}
	outcome := ResolveOutcomeV2{}
	err = engine.store.WithLinearizableKeyTransaction(ctx, key, func(tx TransactionV2) error {
		if tx == nil {
			return fail(FailureInvariant)
		}
		protected, policyErr := tx.LoadProtectedVerificationForShare(ctx, authenticated)
		if policyErr != nil {
			return policyErr
		}
		policy, trustRaw, policyErr := protected.snapshotV2()
		if policyErr != nil || policy.PrincipalID != call.PrincipalID {
			return fail(FailureBinding)
		}
		if policyErr = bindProtectedRequestV2(policy, request); policyErr != nil {
			return policyErr
		}
		slot, lookupErr := tx.LookupSlot(ctx, key)
		if lookupErr != nil {
			return lookupErr
		}
		switch slot.KindV2() {
		case SlotRecordV2:
			record, recordErr := slot.RecordV2()
			if recordErr != nil {
				return recordErr
			}
			if recordErr = record.validateSealV2(); recordErr != nil {
				return recordErr
			}
			if !recordMatchesRequestV2(record, request.Operation, requestDigest, requestRaw) {
				outcome = newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{})
				return nil
			}
			if replayErr := reverifyRecordV2(ctx, tx, policy, trustRaw, record); replayErr != nil {
				return replayErr
			}
			outcome = newOutcomeV2(OutcomeReplayV2, record, TombstoneV2{})
			return nil
		case SlotTombstoneV2:
			tombstone, tombstoneErr := slot.TombstoneV2()
			if tombstoneErr != nil {
				return tombstoneErr
			}
			if tombstoneErr = tombstone.validateSealV2(); tombstoneErr != nil {
				return tombstoneErr
			}
			if tombstoneMatchesV2(tombstone, policy, request.Operation, requestDigest) {
				outcome = newOutcomeV2(OutcomeGoneV2, RecordV2{}, tombstone)
			} else {
				outcome = newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{})
			}
			return nil
		case SlotMissingV2:
		default:
			return fail(FailureInvariant)
		}
		if factory == nil {
			return fail(FailureInternal)
		}
		before, stateErr := tx.LoadStateForUpdate(ctx, request.StateNamespace)
		if stateErr != nil {
			return stateErr
		}
		if bindErr := bindRequestToStateV2(request, policy, before); bindErr != nil {
			if ClassOf(bindErr) == FailureBinding {
				// The transaction-private key reservation must roll back. Returning
				// nil here could commit an unresolved reservation in a real Store.
				return errRollbackConflictV2
			}
			return bindErr
		}
		beforeFields, stateErr := before.FieldsV2()
		if stateErr != nil {
			return stateErr
		}
		// A signed transition always advances exactly once. Preflight SQL-bigint
		// exhaustion before reserving the key or invoking an external signer, so
		// retries cannot create an unbounded stream of unpublishable orphans.
		if beforeFields.Sequence >= uint64(math.MaxInt64) {
			return fail(FailureInvariant)
		}
		if reserveErr := tx.ReserveMissingKey(ctx, key); reserveErr != nil {
			return reserveErr
		}
		startedAt, clockErr := tx.ProtectedNow(ctx)
		if clockErr != nil {
			return clockErr
		}
		signingContext, clockErr := makeSigningContextV2(startedAt)
		if clockErr != nil {
			return clockErr
		}
		materialValue, factoryErr := factory(ctx, before, cloneBytesV2(requestRaw), signingContext)
		if factoryErr != nil {
			return factoryErr
		}
		material, materialErr := materialValue.snapshotV2()
		if materialErr != nil {
			return materialErr
		}
		if !bytes.Equal(material.requestRaw, requestRaw) {
			return fail(FailureBinding)
		}
		completedNow, clockErr := tx.ProtectedNow(ctx)
		if clockErr != nil {
			return clockErr
		}
		startedAt = startedAt.UTC().Truncate(time.Microsecond)
		completedNow = completedNow.UTC().Truncate(time.Microsecond)
		if startedAt.IsZero() || completedNow.IsZero() || completedNow.Before(startedAt) {
			return fail(FailureInvariant)
		}
		if completedNow.Sub(startedAt) > MaximumFactoryDurationV2 {
			return fail(FailureVerification)
		}
		after, claims, verifyErr := verifyMaterialInTransactionV2(
			policy, trustRaw, startedAt, completedNow, policy.CurrentAuthorizationGeneration, before, material,
		)
		if verifyErr != nil {
			return verifyErr
		}
		transition, buildErr := buildTransitionV2(key, before, after, claims)
		if buildErr != nil {
			return buildErr
		}
		record, buildErr := buildRecordV2(key, before, after, transition, material, claims)
		if buildErr != nil {
			return buildErr
		}
		if publishErr := tx.Publish(ctx, before, after, record, transition); publishErr != nil {
			return publishErr
		}
		outcome = newOutcomeV2(OutcomeAppliedV2, record, TombstoneV2{})
		return nil
	})
	if err != nil {
		return classifyStoreOutcomeV2(err)
	}
	if outcome.KindV2() == "" {
		return ResolveOutcomeV2{}, fail(FailureInvariant)
	}
	return outcome, nil
}

// Resolve performs an authoritative exact-result lookup through the same
// per-key barrier as Execute. Only a missing slot observed inside this callback
// can produce OutcomeNotFoundV2. It never reserves a missing key.
func (engine *EngineV2) Resolve(
	ctx context.Context,
	authenticated AuthenticatedCallV2,
	canonicalQuery []byte,
) (ResolveOutcomeV2, error) {
	if engine == nil || engine.store == nil || ctx == nil {
		return ResolveOutcomeV2{}, fail(FailureInternal)
	}
	query, err := finalityanchorexactresultv2.ParseCanonicalResultQueryV1(cloneBytesV2(canonicalQuery))
	if err != nil {
		return ResolveOutcomeV2{}, fail(FailureCanonical)
	}
	call, err := authenticated.snapshotV2()
	if err != nil {
		return ResolveOutcomeV2{}, err
	}
	key, err := NewKeyV2(KeyFieldsV2{PrincipalID: call.PrincipalID, IdempotencyKey: query.IdempotencyKey})
	if err != nil {
		return ResolveOutcomeV2{}, err
	}
	outcome := ResolveOutcomeV2{}
	err = engine.store.WithLinearizableKeyTransaction(ctx, key, func(tx TransactionV2) error {
		if tx == nil {
			return fail(FailureInvariant)
		}
		protected, policyErr := tx.LoadProtectedVerificationForShare(ctx, authenticated)
		if policyErr != nil {
			return policyErr
		}
		policy, trustRaw, policyErr := protected.snapshotV2()
		if policyErr != nil || policy.PrincipalID != call.PrincipalID ||
			query.StateNamespace != policy.AuthorizedStateNamespace ||
			!constantStringV2(query.PrincipalBindingSHA256, policy.AuthorizedPrincipalBindingSHA256) {
			return fail(FailureBinding)
		}
		slot, lookupErr := tx.LookupSlot(ctx, key)
		if lookupErr != nil {
			return lookupErr
		}
		switch slot.KindV2() {
		case SlotMissingV2:
			outcome = newOutcomeV2(OutcomeNotFoundV2, RecordV2{}, TombstoneV2{})
			return nil
		case SlotRecordV2:
			record, recordErr := slot.RecordV2()
			if recordErr != nil {
				return recordErr
			}
			if recordErr = record.validateSealV2(); recordErr != nil {
				return recordErr
			}
			if !recordMatchesQueryV2(record, query) {
				outcome = newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{})
				return nil
			}
			if replayErr := reverifyRecordV2(ctx, tx, policy, trustRaw, record); replayErr != nil {
				return replayErr
			}
			outcome = newOutcomeV2(OutcomeReplayV2, record, TombstoneV2{})
			return nil
		case SlotTombstoneV2:
			tombstone, tombstoneErr := slot.TombstoneV2()
			if tombstoneErr != nil {
				return tombstoneErr
			}
			if tombstoneErr = tombstone.validateSealV2(); tombstoneErr != nil {
				return tombstoneErr
			}
			if tombstoneMatchesV2(tombstone, policy, query.Operation, query.MutationRequestSHA256) {
				outcome = newOutcomeV2(OutcomeGoneV2, RecordV2{}, tombstone)
			} else {
				outcome = newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{})
			}
			return nil
		default:
			return fail(FailureInvariant)
		}
	})
	if err != nil {
		return classifyStoreOutcomeV2(err)
	}
	if outcome.KindV2() == "" {
		return ResolveOutcomeV2{}, fail(FailureInvariant)
	}
	return outcome, nil
}

func verifyMaterialInTransactionV2(
	policy ProtectedVerificationFieldsV2,
	trustRaw []byte,
	earliestCompletion time.Time,
	observedNow time.Time,
	originalAuthorizationGeneration uint64,
	before StateV2,
	material resultMaterialBindingV2,
) (StateV2, finalityanchorsignedresultv2.ClaimsV2, error) {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(material.requestRaw)
	if err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureCanonical)
	}
	if err = bindProtectedRequestV2(policy, request); err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, err
	}
	if err = bindRequestToStateV2(request, policy, before); err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, err
	}
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(material.receiptRaw)
	receiptCompletedAt, receiptTimeOK := parseTimeV2(receipt.CompletedAt)
	observedNow = observedNow.UTC().Truncate(time.Microsecond)
	earliestCompletion = earliestCompletion.UTC().Truncate(time.Microsecond)
	if err != nil || !receiptTimeOK || observedNow.IsZero() || receiptCompletedAt.After(observedNow) ||
		(!earliestCompletion.IsZero() && receiptCompletedAt.Before(earliestCompletion)) {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureVerification)
	}
	beforeFields, _ := before.FieldsV2()
	transitionOperation := ""
	afterPendingStateSHA256 := zeroDigestV2
	afterPendingTransitionOperation := ""
	switch request.Operation {
	case finalityanchorexactresultv2.OperationPrepare:
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalPrepareEvidenceV2(request.Evidence)
		if evidenceErr != nil {
			return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureCanonical)
		}
		transitionOperation = evidence.TransitionOperation
		afterPendingStateSHA256 = evidence.PendingStateSHA256
		afterPendingTransitionOperation = evidence.TransitionOperation
	case finalityanchorexactresultv2.OperationFinalize:
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(request.Evidence)
		prepare, prepareErr := finalityflooranchor.ParseCanonicalPrepareV1(material.beforePrepareRaw)
		if evidenceErr != nil || prepareErr != nil ||
			!constantStringV2(evidence.ExpectedPrepareSHA256, beforeFields.PendingPrepareSHA256) ||
			!constantStringV2(evidence.PendingStateSHA256, beforeFields.PendingStateSHA256) ||
			prepare.Operation != beforeFields.PendingTransitionOperation {
			return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureBinding)
		}
		transitionOperation = beforeFields.PendingTransitionOperation
	default:
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureCanonical)
	}
	audience := finalityanchorsignedresultv2.AudienceV2{
		StateNamespace: request.StateNamespace, PrincipalBindingSHA256: request.PrincipalBindingSHA256,
		AuthorizationGeneration:    originalAuthorizationGeneration,
		MinimumAnchorTrustSequence: policy.MinimumAnchorTrustSequence,
		BeforeStateSequence:        beforeFields.Sequence, BeforeCurrentCheckpointSHA256: beforeFields.CurrentCheckpointSHA256,
		BeforePendingPrepareSHA256:       beforeFields.PendingPrepareSHA256,
		BeforePendingStateSHA256:         beforeFields.PendingStateSHA256,
		BeforePendingTransitionOperation: beforeFields.PendingTransitionOperation,
		AfterPendingStateSHA256:          afterPendingStateSHA256,
		AfterPendingTransitionOperation:  afterPendingTransitionOperation,
		TransitionOperation:              transitionOperation,
	}
	var verified finalityanchorsignedresultv2.VerifiedExactResultV2
	if request.Operation == finalityanchorexactresultv2.OperationPrepare {
		if earliestCompletion.IsZero() {
			verified, err = finalityanchorsignedresultv2.VerifyPrepareExactResultV2(
				trustRaw, material.beforeCheckpointRaw, material.requestRaw, material.responseRaw, material.receiptRaw,
				policy.TrustPin, audience, observedNow,
			)
		} else {
			verified, err = finalityanchorsignedresultv2.VerifyPrepareExactResultAtAdmissionV2(
				trustRaw, material.beforeCheckpointRaw, material.requestRaw, material.responseRaw, material.receiptRaw,
				policy.TrustPin, audience, observedNow,
			)
		}
	} else {
		if earliestCompletion.IsZero() {
			verified, err = finalityanchorsignedresultv2.VerifyFinalizeExactResultV2(
				trustRaw, material.beforeCheckpointRaw, material.beforePrepareRaw, material.requestRaw, material.responseRaw,
				material.receiptRaw, policy.TrustPin, audience, observedNow,
			)
		} else {
			verified, err = finalityanchorsignedresultv2.VerifyFinalizeExactResultAtAdmissionV2(
				trustRaw, material.beforeCheckpointRaw, material.beforePrepareRaw, material.requestRaw, material.responseRaw,
				material.receiptRaw, policy.TrustPin, audience, observedNow,
			)
		}
	}
	if err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureVerification)
	}
	claims, err := verified.ClaimsV2()
	if err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureVerification)
	}
	artifact, err := verified.ArtifactCopyV2()
	if err != nil || !bytes.Equal(artifact, material.artifactRaw) || claims.AuthorizationGeneration != originalAuthorizationGeneration ||
		claims.StateNamespace != request.StateNamespace ||
		!constantStringV2(claims.PrincipalBindingSHA256, request.PrincipalBindingSHA256) {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureBinding)
	}
	after, err := NewStateV2(StateFieldsV2{
		StateNamespace: claims.StateNamespace, Sequence: claims.AfterStateSequence,
		CurrentCheckpointSHA256:    claims.AfterCurrentCheckpointSHA256,
		PendingPrepareSHA256:       claims.AfterPendingPrepareSHA256,
		PendingStateSHA256:         claims.AfterPendingStateSHA256,
		PendingTransitionOperation: claims.AfterPendingTransitionOperation,
	})
	if err != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureInvariant)
	}
	afterFields, _ := after.FieldsV2()
	if validateStateTransitionV2(request.Operation, claims.TransitionOperation, beforeFields, afterFields, claims.ArtifactSHA256) != nil {
		return StateV2{}, finalityanchorsignedresultv2.ClaimsV2{}, fail(FailureInvariant)
	}
	return after, claims, nil
}

func reverifyRecordV2(
	ctx context.Context,
	tx TransactionV2,
	policy ProtectedVerificationFieldsV2,
	trustRaw []byte,
	record RecordV2,
) error {
	if err := record.validateSealV2(); err != nil {
		return err
	}
	if record.document.StateNamespace != policy.AuthorizedStateNamespace ||
		record.document.AuthorizationGeneration > policy.CurrentAuthorizationGeneration {
		return fail(FailureBinding)
	}
	material, err := record.exactMaterialV2()
	if err != nil {
		return err
	}
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(material.requestRaw)
	if err != nil || bindProtectedRequestV2(policy, request) != nil {
		return fail(FailureBinding)
	}
	before, storedAfter, err := record.statesV2()
	if err != nil {
		return err
	}
	current, err := tx.LoadStateForUpdate(ctx, record.document.StateNamespace)
	if err != nil {
		return err
	}
	currentFields, err := current.FieldsV2()
	if err != nil {
		return err
	}
	afterFields, err := storedAfter.FieldsV2()
	if err != nil {
		return err
	}
	if currentFields.Sequence < policy.MinimumStateSequence || currentFields.Sequence < afterFields.Sequence {
		return fail(FailureInvariant)
	}
	if currentFields.Sequence == afterFields.Sequence {
		currentDigest, _ := current.SHA256V2()
		afterDigest, _ := storedAfter.SHA256V2()
		if !constantStringV2(currentDigest, afterDigest) {
			return fail(FailureInvariant)
		}
	} else if err = tx.AssertStateVersionAncestor(ctx, storedAfter, current); err != nil {
		return err
	}
	observedNow, err := tx.ProtectedNow(ctx)
	if err != nil {
		return err
	}
	derivedAfter, claims, err := verifyMaterialInTransactionV2(
		policy, trustRaw, time.Time{}, observedNow, record.document.AuthorizationGeneration, before, material,
	)
	if err != nil {
		return err
	}
	derivedAfterDigest, _ := derivedAfter.SHA256V2()
	storedAfterDigest, _ := storedAfter.SHA256V2()
	if !constantStringV2(derivedAfterDigest, storedAfterDigest) {
		return fail(FailureInvariant)
	}
	key, err := record.KeyV2()
	if err != nil {
		return err
	}
	transition, err := buildTransitionV2(key, before, derivedAfter, claims)
	if err != nil {
		return err
	}
	rebuilt, err := buildRecordV2(key, before, derivedAfter, transition, material, claims)
	if err != nil {
		return err
	}
	rebuiltRaw, _ := rebuilt.CanonicalCopyV2()
	recordRaw, _ := record.CanonicalCopyV2()
	if !bytes.Equal(rebuiltRaw, recordRaw) {
		return fail(FailureInvariant)
	}
	return nil
}

func bindProtectedRequestV2(policy ProtectedVerificationFieldsV2, request finalityanchorexactresultv2.RequestV2) error {
	if request.StateNamespace != policy.AuthorizedStateNamespace ||
		!constantStringV2(request.PrincipalBindingSHA256, policy.AuthorizedPrincipalBindingSHA256) {
		return fail(FailureBinding)
	}
	return nil
}

func bindRequestToStateV2(
	request finalityanchorexactresultv2.RequestV2,
	policy ProtectedVerificationFieldsV2,
	state StateV2,
) error {
	fields, err := state.FieldsV2()
	if err != nil {
		return err
	}
	if fields.StateNamespace != request.StateNamespace || fields.Sequence < policy.MinimumStateSequence ||
		fields.Sequence != request.ExpectedStateSequence ||
		!constantStringV2(fields.CurrentCheckpointSHA256, request.ExpectedCheckpointSHA256) ||
		!constantStringV2(fields.PendingPrepareSHA256, request.ExpectedPendingPrepareSHA256) {
		return fail(FailureBinding)
	}
	if request.Operation == finalityanchorexactresultv2.OperationFinalize {
		evidence, evidenceErr := finalityanchorexactresultv2.ParseCanonicalFinalizeEvidenceV2(request.Evidence)
		if evidenceErr != nil || !constantStringV2(fields.PendingStateSHA256, evidence.PendingStateSHA256) {
			return fail(FailureBinding)
		}
	}
	return nil
}

func recordMatchesRequestV2(record RecordV2, operation, requestDigest string, requestRaw []byte) bool {
	if record.validateSealV2() != nil || record.document.Operation != operation ||
		!constantStringV2(record.document.MutationRequestSHA256, requestDigest) {
		return false
	}
	material, err := record.exactMaterialV2()
	return err == nil && bytes.Equal(material.requestRaw, requestRaw)
}

func recordMatchesQueryV2(record RecordV2, query finalityanchorexactresultv2.ResultQueryV1) bool {
	if record.validateSealV2() != nil || record.document.StateNamespace != query.StateNamespace ||
		record.document.Operation != query.Operation || record.document.IdempotencyKey != query.IdempotencyKey ||
		!constantStringV2(record.document.MutationRequestSHA256, query.MutationRequestSHA256) {
		return false
	}
	material, err := record.exactMaterialV2()
	if err != nil {
		return false
	}
	_, err = finalityanchorexactresultv2.VerifyResultQueryAgainstCanonicalRequest(material.requestRaw, mustCanonicalQueryV2(query))
	return err == nil
}

func tombstoneMatchesV2(
	tombstone TombstoneV2,
	policy ProtectedVerificationFieldsV2,
	operation string,
	requestDigest string,
) bool {
	return tombstone.validateSealV2() == nil && tombstone.document.PrincipalID == policy.PrincipalID &&
		tombstone.document.StateNamespace == policy.AuthorizedStateNamespace &&
		constantStringV2(tombstone.document.PrincipalBindingSHA256, policy.AuthorizedPrincipalBindingSHA256) &&
		tombstone.document.AuthorizationGeneration <= policy.CurrentAuthorizationGeneration &&
		tombstone.document.Operation == operation &&
		constantStringV2(tombstone.document.MutationRequestSHA256, requestDigest)
}

func mustCanonicalQueryV2(query finalityanchorexactresultv2.ResultQueryV1) []byte {
	// Build through the exported request-derived parser contract is preferable,
	// but a stored query is already canonical and fully validated by Resolve.
	// json.Marshal has the exact struct field order used by the ABI.
	raw, _ := marshalCanonicalV2(query)
	return raw
}

func classifyStoreOutcomeV2(err error) (ResolveOutcomeV2, error) {
	if errors.Is(err, errRollbackConflictV2) {
		return newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{}), nil
	}
	if errors.Is(err, ErrPreCommitUnavailable) || errors.Is(err, ErrCommitUnknown) {
		return newOutcomeV2(OutcomeUnavailableV2, RecordV2{}, TombstoneV2{}), nil
	}
	if errors.Is(err, ErrStateCASConflict) {
		return newOutcomeV2(OutcomeConflictV2, RecordV2{}, TombstoneV2{}), nil
	}
	var failure *Failure
	if errors.As(err, &failure) {
		return ResolveOutcomeV2{}, failure
	}
	if errors.Is(err, ErrStoreInvariant) {
		return ResolveOutcomeV2{}, fail(FailureInvariant)
	}
	return ResolveOutcomeV2{}, fail(FailureInternal)
}
