package moneypathfence

import (
	"context"
	"errors"
	"reflect"
)

// executor is only a proof-validating package-internal shell. It never opens a
// transaction, calculates a fence key, accepts an asset scope or invokes
// application DML. It is deliberately unexported: production activation must
// add operation-specific facades instead of exposing generic privilege
// selection. Repository owns the single database command boundary.
type executor struct{ repository Repository }

func newExecutor(repository Repository) (*executor, error) {
	if isNil(repository) || !validateRegistry() {
		return nil, ErrInvalidConfiguration
	}
	return &executor{repository: repository}, nil
}

func (executor *executor) execute(
	ctx context.Context,
	command Command,
) (receipt Receipt, retErr error) {
	if executor == nil || isNil(executor.repository) {
		return Receipt{}, ErrInvalidConfiguration
	}
	if ctx == nil {
		return Receipt{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	envelope, err := commandEnvelopeFrom(command)
	if err != nil {
		return Receipt{}, err
	}

	// A repository panic may have occurred after COMMIT left the client. It is
	// therefore an unknown outcome, never a success and never permission for a
	// new CommandID.
	repositoryReturned := false
	defer func() {
		if !repositoryReturned {
			_ = recover()
			receipt = Receipt{}
			retErr = ErrCommitOutcomeUnknown
		}
	}()

	result, err := executor.repository.ExecuteOwnerCommand(
		ctx,
		CommandView{envelope: envelope},
	)
	repositoryReturned = true
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			// Preserve commit-ambiguity classification while also exposing
			// cancellation. Returning only context.Canceled could invite a caller
			// to treat an unknown COMMIT as an ordinary pre-commit abort.
			return Receipt{}, errors.Join(err, contextErr)
		}
		return Receipt{}, err
	}
	if !validDatabaseResult(envelope, result) {
		if contextErr := ctx.Err(); contextErr != nil {
			return Receipt{}, errors.Join(ErrInvalidDatabaseProof, contextErr)
		}
		return Receipt{}, ErrInvalidDatabaseProof
	}
	// Once the independent resolver has returned an exact COMMITTED ledger
	// proof, a racing cancellation cannot turn that durable outcome back into a
	// pre-COMMIT abort. Return the bound Receipt even if ctx was cancelled while
	// the package validated the proof.
	return receiptFromDatabaseResult(result), nil
}

func receiptFromDatabaseResult(result databaseResult) Receipt {
	return Receipt{
		CommandKind:            result.CommandKind,
		CommandID:              result.CommandID,
		RootKind:               result.RootKind,
		RootID:                 result.RootID,
		RootGenerationBefore:   result.RootGenerationBefore,
		RootGenerationAfter:    result.RootGenerationAfter,
		RootIntentDigest:       result.RootIntentDigest,
		RootAuthorityDigest:    result.RootAuthorityDigest,
		OwnerCommand:           result.OwnerCommand,
		ResolverCommand:        result.ResolverCommand,
		CommandFingerprint:     result.CommandFingerprint,
		ScopeCount:             result.ScopeCount,
		ScopeSetDigest:         result.ScopeSetDigest,
		TargetCount:            result.TargetCount,
		TargetSetDigest:        result.TargetSetDigest,
		MutationCount:          result.MutationCount,
		MutationDigest:         result.MutationDigest,
		AuditCount:             result.AuditCount,
		AuditDigest:            result.AuditDigest,
		OutboxCount:            result.OutboxCount,
		OutboxDigest:           result.OutboxDigest,
		RetryTraceDigest:       result.RetryTraceDigest,
		ExecutedOn:             result.ExecutedOn,
		ResolvedOn:             result.ResolvedOn,
		Durability:             result.Durability,
		AttemptCount:           result.AttemptCount,
		RetrySQLStates:         result.RetrySQLStates,
		IdempotencyLedgerBound: result.IdempotencyLedgerBound,
		CommitStatus:           result.CommitStatus,
		ResolutionMode:         result.ResolutionMode,
		LedgerRecordedAt:       result.LedgerRecordedAt.UTC(),
		ResolvedAt:             result.ResolvedAt.UTC(),
		LedgerProofDigest:      result.LedgerProofDigest,
		ResolutionProofDigest:  result.ResolutionProofDigest,
	}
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
	return errors.Is(err, ErrInvalidConfiguration) ||
		errors.Is(err, ErrInvalidCommand) ||
		errors.Is(err, ErrInvalidDatabaseProof) ||
		errors.Is(err, ErrRetryExhausted) ||
		errors.Is(err, ErrCommitOutcomeUnknown)
}
