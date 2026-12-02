package finalityanchorwitnessdispatchfencepgv2

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
)

type consumptionTransactionV2 struct {
	dbtx                       databaseTransactionV2
	principalID                string
	mode                       ModeV2
	expectation                finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2
	loaded, fenceLoaded        bool
	existingConsumed, consumed bool
}

func (store *consumptionStoreV2) WithLinearizableFenceConsumption(ctx context.Context,
	expectation finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2,
	fn func(finalityanchorwitnessdispatchfencev2.ConsumptionTransactionV2) error) error {
	if store == nil || store.starter == nil || ctx == nil || fn == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	dbtx, err := store.starter.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	closed := false
	defer func() {
		if !closed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), CompletionBudgetV2)
			defer cancel()
			_ = dbtx.Rollback(cleanup)
		}
	}()
	if _, err = dbtx.Exec(ctx, configureConsumptionTransactionSQLV2); err != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	tx := &consumptionTransactionV2{dbtx: dbtx, principalID: store.principalID, mode: store.mode, expectation: expectation}
	if callbackErr := fn(tx); callbackErr != nil {
		if dbtx.Rollback(ctx) != nil {
			return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
		}
		closed = true
		return callbackErr
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < ArmCompletionReserveV2 {
		if dbtx.Rollback(ctx) != nil {
			return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
		}
		closed = true
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	if !tx.consumed && !tx.existingConsumed {
		completion, cancel := context.WithTimeout(context.WithoutCancel(ctx), CompletionBudgetV2)
		defer cancel()
		rollbackErr := dbtx.Rollback(completion)
		closed = rollbackErr == nil || errors.Is(rollbackErr, pgx.ErrTxClosed)
		return finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2
	}
	if tx.existingConsumed {
		completion, cancel := context.WithTimeout(context.WithoutCancel(ctx), CompletionBudgetV2)
		defer cancel()
		rollbackErr := dbtx.Rollback(completion)
		closed = rollbackErr == nil || errors.Is(rollbackErr, pgx.ErrTxClosed)
		// ExistingExact is a locked, independently reloaded durable fact and this
		// transaction staged no write. Losing the ROLLBACK acknowledgement cannot
		// invalidate that fact or turn this no-write path into commit uncertainty.
		return nil
	}
	err = dbtx.Commit(ctx)
	closed = true
	return classifyCommitErrorV2(err)
}

func (tx *consumptionTransactionV2) expectationArgs(expectation finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2) ([]any, error) {
	want, wantErr := tx.expectation.FieldsV2()
	got, gotErr := expectation.FieldsV2()
	if wantErr != nil || gotErr != nil || want != got || got.PrincipalID != tx.principalID {
		return nil, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	return []any{tx.principalID, string(tx.mode), got.IntentID, got.DurableIntentSHA256, got.IntentSHA256,
		got.EffectID, got.PrincipalID, got.StateNamespace, got.Operation, got.IdempotencyKey,
		got.MutationRequestSHA256, got.WitnessEndpointPolicySHA256, int64(got.WitnessPolicyRevision),
		got.RecordSHA256, got.StoredConsumptionOutcomeSHA256}, nil
}

func (tx *consumptionTransactionV2) LoadExactStoredConsumptionForUpdate(ctx context.Context,
	expectation finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	if tx == nil || tx.dbtx == nil || tx.loaded || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, ErrStoreInvariantV2
	}
	args, err := tx.expectationArgs(expectation)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, err
	}
	rows, err := tx.dbtx.Query(ctx, loadExactStoredConsumptionSQLV2, args...)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, classifyStatementErrorV2(err)
	}
	stored, err := exactStoredConsumptionV2(rows)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, err
	}
	tx.loaded = true
	return stored, nil
}

func (tx *consumptionTransactionV2) LoadFenceForConsumptionForUpdate(ctx context.Context,
	expectation finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2) (finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2, error) {
	if tx == nil || !tx.loaded || tx.fenceLoaded || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, ErrStoreInvariantV2
	}
	args, err := tx.expectationArgs(expectation)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, err
	}
	rows, err := tx.dbtx.Query(ctx, loadFenceForConsumptionSQLV2, args...)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, classifyStatementErrorV2(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	var phase string
	var armedRaw, consumedRaw []byte
	if rows.Scan(&phase, &armedRaw, &consumedRaw) != nil || rows.Next() || rows.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, ErrStoreInvariantV2
	}
	armed, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2(armedRaw)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	tx.fenceLoaded = true
	if phase == finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2 && len(consumedRaw) == 0 {
		return finalityanchorwitnessdispatchfencev2.NewArmedConsumptionFenceSlotV2(armed)
	}
	if phase == finalityanchorwitnessdispatchfencev2.FencePhaseConsumedV2 {
		consumed, parseErr := finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2(armed, consumedRaw)
		if parseErr == nil {
			slot, slotErr := finalityanchorwitnessdispatchfencev2.NewConsumedConsumptionFenceSlotV2(consumed)
			if slotErr == nil {
				tx.existingConsumed = true
			}
			return slot, slotErr
		}
	}
	return finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2{}, ErrStoreInvariantV2
}

func (tx *consumptionTransactionV2) ConsumeArmedFence(ctx context.Context,
	armed finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2) (finalityanchorwitnessdispatchfencev2.ConsumedFenceV2, error) {
	if tx == nil || !tx.loaded || !tx.fenceLoaded || tx.existingConsumed || tx.consumed || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	tx.consumed = true
	candidate, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, err
	}
	raw, rawErr := candidate.CanonicalCopyV2()
	sha, shaErr := candidate.SHA256V2()
	args, argErr := tx.expectationArgs(tx.expectation)
	if rawErr != nil || shaErr != nil || argErr != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	rows, err := tx.dbtx.Query(ctx, consumeArmedFenceSQLV2, append(args, raw, sha)...)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, classifyStatementErrorV2(err)
	}
	defer rows.Close()
	var returned []byte
	if !rows.Next() || rows.Scan(&returned) != nil || rows.Next() || rows.Err() != nil || !bytes.Equal(returned, raw) {
		return finalityanchorwitnessdispatchfencev2.ConsumedFenceV2{}, ErrStoreInvariantV2
	}
	return finalityanchorwitnessdispatchfencev2.ParseCanonicalConsumedFenceV2(armed, returned)
}

func exactStoredConsumptionV2(rows pgx.Rows) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	defer rows.Close()
	if !rows.Next() {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	f := finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2{}
	var policy, outboxPolicy int64
	err := rows.Scan(&f.Schema, &f.IntentID, &f.DurableIntentSHA256, &f.IntentSHA256, &f.EffectID,
		&f.PrincipalID, &f.StateNamespace, &f.Operation, &f.IdempotencyKey, &f.MutationRequestSHA256,
		&f.WitnessEndpointPolicySHA256, &policy, &f.RecordRaw, &f.RecordSHA256, &f.BeforeStateRaw,
		&f.BeforeStateSHA256, &f.AfterStateRaw, &f.AfterStateSHA256, &f.OutboxID, &f.OutboxIntentID,
		&f.OutboxEffectID, &f.OutboxRecordSHA256, &outboxPolicy, &f.OutboxBeforeStateSHA256,
		&f.OutboxAfterStateSHA256, &f.OutboxPayloadRaw, &f.OutboxPayloadSHA256, &f.VerifiedAt,
		&f.ValidThrough, &f.AdmittedAt, &f.OutcomeSHA256)
	if err != nil || rows.Next() || rows.Err() != nil || policy <= 0 || outboxPolicy <= 0 {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, ErrStoreInvariantV2
	}
	f.WitnessPolicyRevision, f.OutboxPolicyRevision = uint64(policy), uint64(outboxPolicy)
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(f)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, ErrStoreInvariantV2
	}
	return stored, nil
}
