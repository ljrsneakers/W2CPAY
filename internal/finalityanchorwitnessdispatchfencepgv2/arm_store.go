package finalityanchorwitnessdispatchfencepgv2

import (
	"bytes"
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type armTransactionV2 struct {
	dbtx        databaseTransactionV2
	principalID string
	mode        ModeV2
	spec        finalityanchorwitnessdispatchfencev2.FenceSpecV2
	loaded      bool
	inserted    bool
	row         lockedArmAuthorityRowV2
}

func (store *armStoreV2) WithLinearizableFenceArm(
	ctx context.Context,
	spec finalityanchorwitnessdispatchfencev2.FenceSpecV2,
	fn func(finalityanchorwitnessdispatchfencev2.ArmTransactionV2) error,
) error {
	if store == nil || store.starter == nil || ctx == nil || fn == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	dbtx, err := store.starter.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ArmCompletionReserveV2)
			defer cancel()
			_ = dbtx.Rollback(cleanupCtx)
		}
	}()
	if _, err = dbtx.Exec(ctx, configureArmTransactionSQLV2); err != nil {
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	tx := &armTransactionV2{
		dbtx: dbtx, principalID: store.principalID, mode: store.mode, spec: spec,
	}
	callbackErr := fn(tx)
	if callbackErr != nil {
		if rollbackErr := dbtx.Rollback(ctx); rollbackErr != nil {
			return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
		}
		closed = true
		return callbackErr
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < ArmCompletionReserveV2 {
		if rollbackErr := dbtx.Rollback(ctx); rollbackErr != nil {
			return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
		}
		closed = true
		return finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	commitErr := dbtx.Commit(ctx)
	closed = true
	if commitErr != nil {
		return classifyCommitErrorV2(commitErr)
	}
	return nil
}

func (tx *armTransactionV2) LoadCurrentArmAuthorityForUpdate(
	ctx context.Context,
	spec finalityanchorwitnessdispatchfencev2.FenceSpecV2,
) (finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2, error) {
	if tx == nil || tx.dbtx == nil || tx.loaded || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{}, ErrStoreInvariantV2
	}
	expectedRaw, expectedRawErr := tx.spec.CanonicalCopyV2()
	actualRaw, actualRawErr := spec.CanonicalCopyV2()
	fields, fieldsErr := spec.FieldsV2()
	if expectedRawErr != nil || actualRawErr != nil || fieldsErr != nil || !bytes.Equal(expectedRaw, actualRaw) ||
		fields.PrincipalID != tx.principalID {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	selector := selectorFromFenceSpecV2(fields)
	rows, err := tx.dbtx.Query(ctx, loadArmAuthoritySQLV2, selectorSQLArgumentsV2(
		tx.principalID, tx.mode, selector,
	)...)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{},
			finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2
	}
	row, err := exactArmAuthorityRowV2(rows)
	if err != nil || !row.matchesSelectorV2(selector) {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	authority, err := finalityanchorwitnessdispatchfencev2.NewProtectedArmAuthorityV2(
		finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityFieldsV2{
			DurableIntentSHA256: fields.DurableIntentSHA256, IntentID: fields.IntentID,
			EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
			WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
			IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
			WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
			WitnessPolicyRevision:         fields.WitnessPolicyRevision,
			CurrentWitnessPolicySHA256:    row.currentWitnessPolicySHA256,
		},
	)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	tx.loaded, tx.row = true, row
	return authority, nil
}

func (tx *armTransactionV2) InsertOrLoadArmedFence(
	ctx context.Context,
	fence finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
) (finalityanchorwitnessdispatchfencev2.ArmSlotV2, error) {
	if tx == nil || tx.dbtx == nil || !tx.loaded || tx.inserted || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{}, ErrStoreInvariantV2
	}
	tx.inserted = true
	fields, fieldsErr := fence.FieldsV2()
	fenceRaw, rawErr := fence.CanonicalCopyV2()
	fenceSHA, shaErr := fence.SHA256V2()
	specRaw, specRawErr := tx.spec.CanonicalCopyV2()
	specSHA, specSHAErr := tx.spec.SHA256V2()
	selector := selectorFromFenceSpecV2(fields.FenceSpecFieldsV2)
	if fieldsErr != nil || rawErr != nil || shaErr != nil || specRawErr != nil || specSHAErr != nil ||
		!tx.row.matchesSelectorV2(selector) ||
		!constantStringV2(fields.CurrentWitnessPolicySHA256, tx.row.currentWitnessPolicySHA256) {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	arguments := selectorSQLArgumentsV2(tx.principalID, tx.mode, selector)
	arguments = append(arguments,
		fields.CurrentWitnessPolicySHA256, specRaw, specSHA, fenceRaw, fenceSHA,
	)
	rows, err := tx.dbtx.Query(ctx, insertOrLoadArmedFenceSQLV2, arguments...)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{}, classifyStatementErrorV2(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	var disposition, phase, returnedSHA string
	var returnedRaw []byte
	if err = rows.Scan(&disposition, &phase, &returnedRaw, &returnedSHA); err != nil ||
		rows.Next() || rows.Err() != nil || phase != finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2 ||
		!bytes.Equal(returnedRaw, fenceRaw) || !constantStringV2(returnedSHA, fenceSHA) {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	rows.Close()
	stored, err := finalityanchorwitnessdispatchfencev2.ParseCanonicalArmedFenceV2(returnedRaw)
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
	switch finalityanchorwitnessdispatchfencev2.ArmDispositionV2(disposition) {
	case finalityanchorwitnessdispatchfencev2.ArmInsertNewArmedV2:
		return finalityanchorwitnessdispatchfencev2.NewKnownNewArmedSlotV2(stored)
	case finalityanchorwitnessdispatchfencev2.ArmInsertExistingArmedV2:
		return finalityanchorwitnessdispatchfencev2.NewExistingExactArmedSlotV2(stored)
	default:
		return finalityanchorwitnessdispatchfencev2.ArmSlotV2{},
			finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2
	}
}

func exactArmAuthorityRowV2(rows pgx.Rows) (lockedArmAuthorityRowV2, error) {
	defer rows.Close()
	if !rows.Next() {
		return lockedArmAuthorityRowV2{}, ErrStoreInvariantV2
	}
	row, err := scanLockedArmAuthorityV2(rows)
	if err != nil || rows.Next() || rows.Err() != nil {
		return lockedArmAuthorityRowV2{}, ErrStoreInvariantV2
	}
	rows.Close()
	return row, nil
}

func selectorSQLArgumentsV2(
	principalID string,
	mode ModeV2,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) []any {
	return []any{
		principalID, string(mode), selector.DurableIntentSHA256, selector.IntentID,
		selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation,
		selector.IdempotencyKey, selector.MutationRequestSHA256,
		selector.WitnessEndpointManifestSHA256, int64(selector.WitnessPolicyRevision),
	}
}
