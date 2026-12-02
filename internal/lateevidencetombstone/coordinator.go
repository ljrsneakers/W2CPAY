package lateevidencetombstone

import (
	"context"
	"errors"
	"reflect"
)

// coordinator is deliberately package-private. There is no production
// constructor or exported Execute method. A later activation must add two
// separately reviewed, operation-specific facades rather than exporting this
// proof-validation shell.
type coordinator struct{ repository repository }

func newCoordinator(repository repository) (*coordinator, error) {
	if isNil(repository) {
		return nil, errInvalidConfiguration
	}
	return &coordinator{repository: repository}, nil
}

func (coordinator *coordinator) closeNoValidPayment(
	ctx context.Context,
	command CloseNoValidPaymentCommand,
) (receipt CloseReceipt, retErr error) {
	if coordinator == nil || isNil(coordinator.repository) {
		return CloseReceipt{}, errInvalidConfiguration
	}
	if ctx == nil {
		return CloseReceipt{}, errInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return CloseReceipt{}, err
	}
	view, err := closeCommandView(command)
	if err != nil {
		return CloseReceipt{}, err
	}

	repositoryReturned := false
	defer func() {
		if !repositoryReturned {
			_ = recover()
			receipt = CloseReceipt{}
			retErr = errCommitOutcomeUnknown
		}
	}()

	result, err := coordinator.repository.CloseNoValidPayment(ctx, view)
	repositoryReturned = true
	repositoryReadbackUnavailable := err == errCurrentReadbackUnavailable
	if err != nil && !repositoryReadbackUnavailable {
		return CloseReceipt{}, joinContextError(err, ctx.Err())
	}
	if !validCloseImmutableDatabaseResult(view, result) {
		return CloseReceipt{}, joinContextError(errInvalidDatabaseProof, ctx.Err())
	}
	if repositoryReadbackUnavailable {
		return CloseReceipt{}, joinContextError(errCurrentReadbackUnavailable, ctx.Err())
	}
	if !closeCurrentReadbackAvailable(result) {
		return CloseReceipt{}, joinContextError(errCurrentReadbackUnavailable, ctx.Err())
	}
	if !validCloseCurrentDatabaseResult(result) {
		return CloseReceipt{}, joinContextError(errInvalidDatabaseProof, ctx.Err())
	}
	// A fully validated authoritative-primary COMMITTED ledger and tombstone
	// wins over cancellation that raced after the repository call.
	return closeReceipt(result), nil
}

func (coordinator *coordinator) recordLateEvidence(
	ctx context.Context,
	command RecordLateEvidenceCommand,
) (receipt LateEvidenceReceipt, retErr error) {
	if coordinator == nil || isNil(coordinator.repository) {
		return LateEvidenceReceipt{}, errInvalidConfiguration
	}
	if ctx == nil {
		return LateEvidenceReceipt{}, errInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return LateEvidenceReceipt{}, err
	}
	view, err := lateEvidenceCommandView(command)
	if err != nil {
		return LateEvidenceReceipt{}, err
	}

	repositoryReturned := false
	defer func() {
		if !repositoryReturned {
			_ = recover()
			receipt = LateEvidenceReceipt{}
			retErr = errCommitOutcomeUnknown
		}
	}()

	result, err := coordinator.repository.RecordLateEvidence(ctx, view)
	repositoryReturned = true
	repositoryReadbackUnavailable := err == errCurrentReadbackUnavailable
	if err != nil && !repositoryReadbackUnavailable {
		return LateEvidenceReceipt{}, joinContextError(err, ctx.Err())
	}
	if !validLateEvidenceImmutableDatabaseResult(view, result) {
		return LateEvidenceReceipt{}, joinContextError(errInvalidDatabaseProof, ctx.Err())
	}
	if repositoryReadbackUnavailable {
		return LateEvidenceReceipt{}, joinContextError(errCurrentReadbackUnavailable, ctx.Err())
	}
	if !lateCurrentReadbacksAvailable(result) {
		return LateEvidenceReceipt{}, joinContextError(errCurrentReadbackUnavailable, ctx.Err())
	}
	if !validLateEvidenceCurrentDatabaseResult(result) {
		return LateEvidenceReceipt{}, joinContextError(errInvalidDatabaseProof, ctx.Err())
	}
	return lateEvidenceReceipt(result), nil
}

func closeReceipt(result closeDatabaseResult) CloseReceipt {
	return CloseReceipt{
		CommandID:                          result.Proof.CommandID,
		BusinessRoot:                       result.CommandRoot,
		Invoice:                            result.CommandInvoice,
		Epoch:                              result.Epoch,
		LockedScope:                        result.LockedScope,
		ExactTuple:                         result.ExactTuple,
		SafeThrough:                        result.SafeThrough,
		Absence:                            result.Absence,
		PaidEscape:                         result.PaidEscape,
		Evidence:                           result.Evidence,
		Original:                           result.Original,
		Current:                            result.Current,
		CurrentReadback:                    result.CurrentReadback,
		Effects:                            result.Effects,
		Tombstone:                          result.Tombstone,
		Immutability:                       result.Immutability,
		ExecutedOn:                         result.Proof.ExecutedOn,
		ResolvedOn:                         result.Proof.ResolvedOn,
		Durability:                         result.Proof.Durability,
		LedgerID:                           result.Proof.LedgerID,
		ResolutionRecordID:                 result.Proof.ResolutionRecordID,
		AttemptCount:                       result.Proof.AttemptCount,
		RetrySQLStates:                     result.Proof.RetrySQLStates,
		CommitStatus:                       result.Proof.CommitStatus,
		ResolutionMode:                     result.Proof.ResolutionMode,
		LedgerRecordedAt:                   result.Proof.LedgerRecordedAt.UTC(),
		ResolvedAt:                         result.Proof.ResolvedAt.UTC(),
		LedgerProofDigest:                  result.Proof.LedgerProofDigest,
		ResolutionRecordImmutabilityDigest: result.Proof.ResolutionRecordImmutabilityDigest,
		ResolutionRecordDigest:             result.Proof.ResolutionRecordDigest,
		ResolutionProofDigest:              result.Proof.ResolutionProofDigest,
	}
}

func lateEvidenceReceipt(result lateEvidenceDatabaseResult) LateEvidenceReceipt {
	dispositions := append([]LateDispositionResult(nil), result.Dispositions...)
	return LateEvidenceReceipt{
		CommandID:                          result.Proof.CommandID,
		EvidenceRoot:                       result.EvidenceRoot,
		Epoch:                              result.Epoch,
		LockedScope:                        result.LockedScope,
		CandidateSelection:                 result.CandidateSelection,
		CandidateSetCount:                  result.CandidateSetCount,
		CandidateSetDigest:                 result.CandidateSetDigest,
		Dispositions:                       dispositions,
		ExecutedOn:                         result.Proof.ExecutedOn,
		ResolvedOn:                         result.Proof.ResolvedOn,
		Durability:                         result.Proof.Durability,
		LedgerID:                           result.Proof.LedgerID,
		ResolutionRecordID:                 result.Proof.ResolutionRecordID,
		AttemptCount:                       result.Proof.AttemptCount,
		RetrySQLStates:                     result.Proof.RetrySQLStates,
		CommitStatus:                       result.Proof.CommitStatus,
		ResolutionMode:                     result.Proof.ResolutionMode,
		LedgerRecordedAt:                   result.Proof.LedgerRecordedAt.UTC(),
		ResolvedAt:                         result.Proof.ResolvedAt.UTC(),
		LedgerProofDigest:                  result.Proof.LedgerProofDigest,
		ResolutionRecordImmutabilityDigest: result.Proof.ResolutionRecordImmutabilityDigest,
		ResolutionRecordDigest:             result.Proof.ResolutionRecordDigest,
		ResolutionProofDigest:              result.Proof.ResolutionProofDigest,
	}
}

func joinContextError(err, contextErr error) error {
	if contextErr == nil {
		return err
	}
	return errors.Join(err, contextErr)
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func IsContractError(err error) bool {
	return errors.Is(err, errInvalidConfiguration) || errors.Is(err, errInvalidCommand) ||
		errors.Is(err, errInvalidDatabaseProof) || errors.Is(err, errCommitOutcomeUnknown) ||
		errors.Is(err, errLedgerAbsent) || errors.Is(err, errLedgerUnknown) ||
		errors.Is(err, errCurrentReadbackUnavailable) || errors.Is(err, errBusinessInvariant)
}
