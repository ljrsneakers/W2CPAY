package finalityanchorwitnessadmissionpgv2

import (
	"context"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

type transactionV2 struct {
	db          databaseTransactionV2
	principalID string
	intentID    string
	key         finalityanchorexactledgerv2.KeyFieldsV2
	closed      bool

	intent finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2
	policy finalityanchorwitnessadmissionv2.ProtectedPolicyV2
	state  finalityanchorexactledgerv2.StateV2

	intentLoaded, policyLoaded, stateLoaded, consumed bool
	nowCalls                                          int
	lastNow                                           time.Time
}

func (tx *transactionV2) LoadResolveOnlyIntentForUpdate(ctx context.Context, handle finalityanchorwitnessadmissionv2.IntentHandleV2) (finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2, error) {
	if tx == nil || tx.closed || tx.intentLoaded {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, ErrCallOrderV2
	}
	intentID, err := handle.IntentIDV2()
	if err != nil || intentID != tx.intentID {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	row, err := scanAdmissionSnapshotV2(tx.db.QueryRow(ctx, loadSnapshotSQLV2, tx.principalID, tx.intentID, tx.key.PrincipalID, tx.key.IdempotencyKey))
	if err != nil {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, classifyPreCommitErrorV2(err)
	}
	intent, policy, state, err := row.valuesV2()
	if err != nil {
		return finalityanchorwitnessadmissionv2.ResolveOnlyIntentV2{}, err
	}
	tx.intent, tx.policy, tx.state, tx.intentLoaded = intent, policy, state, true
	return intent, nil
}

func (tx *transactionV2) LoadProtectedPolicyForAdmission(context.Context) (finalityanchorwitnessadmissionv2.ProtectedPolicyV2, error) {
	if tx == nil || tx.closed || !tx.intentLoaded || tx.policyLoaded {
		return finalityanchorwitnessadmissionv2.ProtectedPolicyV2{}, ErrCallOrderV2
	}
	tx.policyLoaded = true
	return tx.policy, nil
}

func (tx *transactionV2) LoadCurrentStateForUpdate(_ context.Context, namespace string) (finalityanchorexactledgerv2.StateV2, error) {
	if tx == nil || tx.closed || !tx.policyLoaded || tx.stateLoaded {
		return finalityanchorexactledgerv2.StateV2{}, ErrCallOrderV2
	}
	fields, err := tx.state.FieldsV2()
	if err != nil || fields.StateNamespace != namespace {
		return finalityanchorexactledgerv2.StateV2{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	tx.stateLoaded = true
	return tx.state, nil
}

func (tx *transactionV2) ProtectedNow(ctx context.Context) (time.Time, error) {
	if tx == nil || tx.closed || !tx.stateLoaded || tx.consumed || tx.nowCalls >= 2 {
		return time.Time{}, ErrCallOrderV2
	}
	var now time.Time
	if err := tx.db.QueryRow(ctx, protectedNowSQLV2).Scan(&now); err != nil {
		return time.Time{}, classifyPreCommitErrorV2(err)
	}
	now = now.UTC().Truncate(time.Microsecond)
	if now.IsZero() || (!tx.lastNow.IsZero() && now.Before(tx.lastNow)) {
		return time.Time{}, finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	tx.nowCalls++
	tx.lastNow = now
	return now, nil
}

func (tx *transactionV2) ConsumeVerified(ctx context.Context, value finalityanchorwitnessadmissionv2.VerifiedAdmissionV2) error {
	if tx == nil || tx.closed || !tx.stateLoaded || tx.nowCalls != 2 || tx.consumed {
		return ErrCallOrderV2
	}
	record, recordErr := value.RecordV2()
	recordRaw, recordRawErr := record.CanonicalCopyV2()
	recordSHA, recordSHAErr := record.SHA256V2()
	key, keyErr := record.KeyV2()
	keyFields, keyFieldsErr := key.FieldsV2()
	operation, operationErr := record.OperationV2()
	requestSHA, requestSHAErr := record.RequestSHA256V2()
	inputs, inputsErr := record.VerificationInputsV2()
	requestRaw, requestRawErr := inputs.CanonicalRequestCopyV2()
	before, beforeErr := value.BeforeStateV2()
	after, afterErr := value.AfterStateV2()
	beforeRaw, beforeRawErr := before.CanonicalCopyV2()
	afterRaw, afterRawErr := after.CanonicalCopyV2()
	beforeSHA, beforeSHAErr := before.SHA256V2()
	afterSHA, afterSHAErr := after.SHA256V2()
	intentID, intentIDErr := value.IntentIDV2()
	effectID, effectIDErr := value.EffectIDV2()
	durableSHA, durableSHAErr := value.DurableIntentSHA256V2()
	lockedSHA, lockedSHAErr := value.LockedConsumptionIntentSHA256V2()
	endpointSHA, endpointSHAErr := value.WitnessEndpointPolicySHA256V2()
	revision, revisionErr := value.PolicyRevisionV2()
	verifiedAt, verifiedAtErr := value.VerifiedAtV2()
	validThrough, validThroughErr := value.ValidThroughV2()
	if recordErr != nil || recordRawErr != nil || recordSHAErr != nil || keyErr != nil || keyFieldsErr != nil ||
		operationErr != nil || requestSHAErr != nil || inputsErr != nil || requestRawErr != nil || beforeErr != nil || afterErr != nil ||
		beforeRawErr != nil || afterRawErr != nil || beforeSHAErr != nil || afterSHAErr != nil || intentIDErr != nil || effectIDErr != nil ||
		durableSHAErr != nil || lockedSHAErr != nil || endpointSHAErr != nil || revisionErr != nil || verifiedAtErr != nil || validThroughErr != nil {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	request, err := parseRequestV2(requestRaw)
	if err != nil || intentID != tx.intentID || keyFields != tx.key || request.StateNamespace == "" {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	var admittedAt time.Time
	var outcomeSHA string
	err = tx.db.QueryRow(ctx, consumeVerifiedSQLV2,
		intentID, durableSHA, lockedSHA, effectID, keyFields.PrincipalID, request.StateNamespace,
		operation, keyFields.IdempotencyKey, requestSHA, endpointSHA, int64(revision),
		recordRaw, recordSHA, beforeRaw, beforeSHA, afterRaw, afterSHA, verifiedAt, validThrough,
	).Scan(&admittedAt, &outcomeSHA)
	if err != nil {
		return classifyConsumeErrorV2(err)
	}
	admittedAt = admittedAt.UTC().Truncate(time.Microsecond)
	if admittedAt.Before(verifiedAt) || !admittedAt.Before(validThrough) || !validDigestV2(outcomeSHA) {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	tx.consumed = true
	return nil
}

type parsedRequestV2 struct{ StateNamespace string }

func parseRequestV2(raw []byte) (parsedRequestV2, error) {
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(raw)
	if err != nil {
		return parsedRequestV2{}, err
	}
	return parsedRequestV2{StateNamespace: request.StateNamespace}, nil
}

func classifyConsumeErrorV2(err error) error {
	return classifyPreCommitErrorV2(err)
}

var _ finalityanchorwitnessadmissionv2.TransactionV2 = (*transactionV2)(nil)
