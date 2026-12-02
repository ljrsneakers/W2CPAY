package finalityanchorwitnessadmissionpgv2

import (
	"bytes"
	"context"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

const resolutionRollbackTimeoutV2 = 5 * time.Second

type consumptionResolutionTransactionV2 struct {
	db             databaseTransactionV2
	principalID    string
	intentID       string
	key            finalityanchorexactledgerv2.KeyFieldsV2
	closed         bool
	loaded         bool
	joined         bool
	positiveJoined bool
	lockedRow      consumptionIntentRowV2
	lockedSHA      string
}

func (store *StoreV2) WithLinearizableConsumptionResolution(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
	key finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorwitnessadmissionv2.ConsumptionResolutionTransactionV2) error,
) error {
	if store == nil || store.starter == nil || ctx == nil || fn == nil {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	intentID, intentErr := handle.IntentIDV2()
	keyFields, keyErr := key.FieldsV2()
	if intentErr != nil || keyErr != nil || keyFields.PrincipalID != store.principalID {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	dbtx, err := store.starter.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2
	}
	closed := false
	defer func() {
		if !closed {
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resolutionRollbackTimeoutV2)
			defer cancel()
			_ = dbtx.Rollback(rollbackCtx)
		}
	}()
	var barrierOK bool
	err = dbtx.QueryRow(ctx, beginConsumptionResolutionSQLV2, store.principalID, store.mode,
		intentID, keyFields.PrincipalID, keyFields.IdempotencyKey).Scan(&barrierOK)
	if err != nil || !barrierOK {
		return classifyPreCommitErrorV2(err)
	}
	tx := &consumptionResolutionTransactionV2{
		db: dbtx, principalID: store.principalID, intentID: intentID, key: keyFields,
	}
	callbackErr := fn(tx)
	tx.closed = true
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resolutionRollbackTimeoutV2)
	defer cancel()
	rollbackErr := dbtx.Rollback(rollbackCtx)
	closed = rollbackErr == nil || errors.Is(rollbackErr, pgx.ErrTxClosed)
	if completionErr := consumptionResolutionCompletionV2(tx.positiveJoined, callbackErr, rollbackErr); completionErr != nil {
		return completionErr
	}
	if !tx.loaded || !tx.joined {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	return nil
}

func (tx *consumptionResolutionTransactionV2) LoadExistingIntentAndEffectForUpdate(
	ctx context.Context,
	handle finalityanchorwitnessadmissionv2.IntentHandleV2,
) (finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2, error) {
	if tx == nil || tx.closed || tx.loaded {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, ErrCallOrderV2
	}
	intentID, err := handle.IntentIDV2()
	if err != nil || intentID != tx.intentID {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	row, err := scanConsumptionIntentV2(tx.db.QueryRow(ctx, loadConsumptionIntentSQLV2,
		tx.principalID, tx.intentID, tx.key.PrincipalID, tx.key.IdempotencyKey))
	if err != nil {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, classifyPreCommitErrorV2(err)
	}
	locked, err := row.valueV2()
	if err != nil {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, err
	}
	lockedSHA, err := locked.SHA256V2()
	if err != nil {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	tx.lockedRow, tx.lockedSHA = row, lockedSHA
	tx.loaded = true
	return locked, nil
}

func (tx *consumptionResolutionTransactionV2) LoadExactConsumptionForUpdate(
	ctx context.Context,
	locked finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	if tx == nil || tx.closed || !tx.loaded || tx.joined {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, ErrCallOrderV2
	}
	lockedSHA, shaErr := locked.SHA256V2()
	durableSHA, durableErr := locked.DurableIntentSHA256V2()
	fields := tx.lockedRow
	if shaErr != nil || durableErr != nil || lockedSHA != tx.lockedSHA || durableSHA != fields.durableIntentSHA256 ||
		fields.intentID != tx.intentID || fields.principalID != tx.principalID || fields.idempotencyKey != tx.key.IdempotencyKey {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	rows, err := tx.db.Query(ctx, loadConsumptionResolutionSQLV2,
		tx.principalID, tx.intentID, fields.durableIntentSHA256, lockedSHA,
		fields.effectID, fields.stateNamespace, fields.operation, fields.idempotencyKey,
		fields.mutationRequestSHA256, fields.endpointPolicySHA256,
		fields.policyRevision, fields.observedRecordSHA256)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, classifyPreCommitErrorV2(err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, classifyPreCommitErrorV2(rows.Err())
		}
		tx.joined = true
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessadmissionv2.ErrConsumptionAbsentV2
	}
	storedFields, scanErr := scanStoredConsumptionFieldsV2(rows)
	if scanErr != nil || rows.Next() {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	if rows.Err() != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, classifyPreCommitErrorV2(rows.Err())
	}
	stored, err := finalityanchorwitnessadmissionv2.NewStoredConsumptionV2(storedFields)
	if err != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	tx.joined = true
	tx.positiveJoined = true
	return stored, nil
}

func consumptionResolutionCompletionV2(positiveJoined bool, callbackErr, rollbackErr error) error {
	rollbackClosed := rollbackErr == nil || errors.Is(rollbackErr, pgx.ErrTxClosed)
	if !rollbackClosed && !positiveJoined {
		return finalityanchorwitnessadmissionv2.ErrConsumptionResolutionUnknownV2
	}
	if callbackErr != nil {
		return callbackErr
	}
	// A positive join is a complete, immutable, independently reloaded durable
	// fact and this resolver transaction performs no write. Losing the ROLLBACK
	// acknowledgement cannot invalidate the exact StoredConsumption. A clean
	// absence never takes this path because another writer may consume after the
	// resolver loses its locks.
	return nil
}

type consumptionIntentRowV2 struct {
	durableIntentSHA256, intentID, effectID, principalID, stateNamespace string
	operation, idempotencyKey                                            string
	canonicalIntentRaw, canonicalRequestRaw                              []byte
	mutationRequestSHA256                                                string
	observedRecordRaw                                                    []byte
	observedRecordSHA256, phase, endpointPolicySHA256                    string
	policyRevision                                                       int64
}

func scanConsumptionIntentV2(row interface{ Scan(...any) error }) (consumptionIntentRowV2, error) {
	var value consumptionIntentRowV2
	err := row.Scan(
		&value.durableIntentSHA256, &value.intentID, &value.effectID, &value.principalID,
		&value.stateNamespace, &value.operation, &value.idempotencyKey, &value.canonicalIntentRaw,
		&value.canonicalRequestRaw, &value.mutationRequestSHA256, &value.observedRecordRaw,
		&value.observedRecordSHA256, &value.phase, &value.endpointPolicySHA256, &value.policyRevision,
	)
	return value, err
}

func (value consumptionIntentRowV2) valueV2() (finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2, error) {
	if value.policyRevision <= 0 || value.policyRevision > math.MaxInt64 || !validDigestV2(value.durableIntentSHA256) ||
		!validDigestV2(value.observedRecordSHA256) || !validDigestV2(value.endpointPolicySHA256) {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	durable, err := parseDurableIntentV2(value.canonicalIntentRaw)
	if err != nil || durable.IntentID != value.intentID || durable.EffectID != value.effectID ||
		durable.PrincipalID != value.principalID || durable.StateNamespace != value.stateNamespace ||
		durable.Operation != value.operation || durable.IdempotencyKey != value.idempotencyKey ||
		durable.MutationRequestSHA256 != value.mutationRequestSHA256 || durable.SHA256 != value.durableIntentSHA256 ||
		durable.PolicyRevision != uint64(value.policyRevision) || !bytes.Equal(durable.CanonicalRequestRaw, value.canonicalRequestRaw) {
		return finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	return finalityanchorwitnessadmissionv2.NewLockedConsumptionIntentV2(
		finalityanchorwitnessadmissionv2.LockedConsumptionIntentFieldsV2{
			IntentID: value.intentID, DurableIntentSHA256: value.durableIntentSHA256,
			EffectID: value.effectID, PrincipalID: value.principalID, StateNamespace: value.stateNamespace,
			Operation: value.operation, IdempotencyKey: value.idempotencyKey,
			CanonicalRequestRaw: value.canonicalRequestRaw, MutationRequestSHA256: value.mutationRequestSHA256,
			ObservedRecordRaw: value.observedRecordRaw, ObservedRecordSHA256: value.observedRecordSHA256,
			Phase: value.phase, WitnessEndpointPolicySHA256: value.endpointPolicySHA256,
			WitnessPolicyRevision: uint64(value.policyRevision),
		},
	)
}

type parsedDurableIntentV2 struct {
	IntentID, EffectID, PrincipalID, StateNamespace, Operation, IdempotencyKey string
	MutationRequestSHA256, SHA256                                              string
	CanonicalRequestRaw                                                        []byte
	PolicyRevision                                                             uint64
}

func parseDurableIntentV2(raw []byte) (parsedDurableIntentV2, error) {
	value, err := parseDurableV2(raw)
	if err != nil {
		return parsedDurableIntentV2{}, err
	}
	fields, fieldsErr := value.FieldsV2()
	sha, shaErr := value.SHA256V2()
	if fieldsErr != nil || shaErr != nil {
		return parsedDurableIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	return parsedDurableIntentV2{
		IntentID: fields.IntentID, EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		StateNamespace: fields.StateNamespace, Operation: fields.Operation, IdempotencyKey: fields.IdempotencyKey,
		MutationRequestSHA256: fields.MutationRequestSHA256, SHA256: sha,
		CanonicalRequestRaw: append([]byte(nil), fields.CanonicalRequestRaw...), PolicyRevision: fields.WitnessPolicyRevision,
	}, nil
}

func scanStoredConsumptionFieldsV2(row interface{ Scan(...any) error }) (finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2, error) {
	var value finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2
	var revision, outboxRevision int64
	err := row.Scan(
		&value.Schema, &value.IntentID, &value.DurableIntentSHA256, &value.IntentSHA256,
		&value.EffectID, &value.PrincipalID, &value.StateNamespace, &value.Operation,
		&value.IdempotencyKey, &value.MutationRequestSHA256, &value.WitnessEndpointPolicySHA256,
		&revision, &value.RecordRaw, &value.RecordSHA256, &value.BeforeStateRaw,
		&value.BeforeStateSHA256, &value.AfterStateRaw, &value.AfterStateSHA256,
		&value.OutboxID, &value.OutboxIntentID, &value.OutboxEffectID, &value.OutboxRecordSHA256,
		&outboxRevision, &value.OutboxBeforeStateSHA256, &value.OutboxAfterStateSHA256,
		&value.OutboxPayloadRaw, &value.OutboxPayloadSHA256, &value.VerifiedAt,
		&value.ValidThrough, &value.AdmittedAt, &value.OutcomeSHA256,
	)
	if err != nil || revision <= 0 || outboxRevision <= 0 || revision > math.MaxInt64 || outboxRevision > math.MaxInt64 {
		return finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	value.WitnessPolicyRevision = uint64(revision)
	value.OutboxPolicyRevision = uint64(outboxRevision)
	return value, nil
}

var _ finalityanchorwitnessadmissionv2.ConsumptionResolverStoreV2 = (*StoreV2)(nil)
var _ finalityanchorwitnessadmissionv2.ConsumptionResolutionTransactionV2 = (*consumptionResolutionTransactionV2)(nil)
