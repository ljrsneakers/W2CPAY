package finalityanchorexactledgerpgv2

import (
	"context"
	"math"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

const (
	loadPolicySQLV2 = "select principal_id, state_namespace, principal_binding_sha256, authorization_generation, " +
		"minimum_anchor_trust_sequence, minimum_state_sequence, trust_raw, trust_pin " +
		"from " + CandidateSchemaV2 + ".load_policy_for_share_v2($1, $2)"
	protectedNowSQLV2 = "select " + CandidateSchemaV2 + ".protected_now_v2($1, $2)"
	lookupSlotSQLV2   = "select slot_kind, canonical_raw from " + CandidateSchemaV2 + ".lookup_slot_v2($1, $2, $3)"
	reserveSQLV2      = "select " + CandidateSchemaV2 + ".reserve_missing_key_v2($1, $2)"
	loadStateSQLV2    = "select state_raw from " + CandidateSchemaV2 + ".load_state_for_update_v2($1, $2, $3)"
	ancestorSQLV2     = "select " + CandidateSchemaV2 + ".assert_state_ancestor_v2($1, $2, $3, $4, $5, $6)"
	publishSQLV2      = "select " + CandidateSchemaV2 + ".publish_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
)

type transactionV2 struct {
	db               databaseTransactionV2
	principalID      string
	idempotencyKey   string
	mode             ModeV2
	closed           bool
	policyLoaded     bool
	lookedUp         bool
	loadedState      bool
	reserved         bool
	published        bool
	stateNamespace   string
	beforeState      string
	lastProtectedNow time.Time
}

func (t *transactionV2) usableV2() bool {
	return t != nil && t.db != nil && !t.closed && t.principalID != "" && t.idempotencyKey != ""
}

func (t *transactionV2) LoadProtectedVerificationForShare(
	ctx context.Context,
	authenticated finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	if !t.usableV2() || ctx == nil || t.policyLoaded {
		return finalityanchorexactledgerv2.ProtectedVerificationV2{}, ErrModeViolationV2
	}
	call, err := authenticated.FieldsV2()
	if err != nil || call.PrincipalID != t.principalID {
		return finalityanchorexactledgerv2.ProtectedVerificationV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	fields := finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{}
	var authorizationGeneration int64
	var minimumTrustSequence int64
	var minimumStateSequence int64
	err = t.db.QueryRow(ctx, loadPolicySQLV2, t.principalID, string(t.mode)).Scan(
		&fields.PrincipalID,
		&fields.AuthorizedStateNamespace,
		&fields.AuthorizedPrincipalBindingSHA256,
		&authorizationGeneration,
		&minimumTrustSequence,
		&minimumStateSequence,
		&fields.TrustRaw,
		&fields.TrustPin,
	)
	if err != nil {
		return finalityanchorexactledgerv2.ProtectedVerificationV2{}, classifyPreCommitErrorV2(err)
	}
	if authorizationGeneration <= 0 || minimumTrustSequence <= 0 || minimumStateSequence <= 0 {
		return finalityanchorexactledgerv2.ProtectedVerificationV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	fields.CurrentAuthorizationGeneration = uint64(authorizationGeneration)
	fields.MinimumAnchorTrustSequence = uint64(minimumTrustSequence)
	fields.MinimumStateSequence = uint64(minimumStateSequence)
	protected, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(fields)
	if err != nil {
		return finalityanchorexactledgerv2.ProtectedVerificationV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	t.policyLoaded = true
	return protected, nil
}

func (t *transactionV2) ProtectedNow(ctx context.Context) (time.Time, error) {
	if !t.usableV2() || ctx == nil || !t.policyLoaded {
		return time.Time{}, ErrModeViolationV2
	}
	var observed time.Time
	if err := t.db.QueryRow(ctx, protectedNowSQLV2, t.principalID, string(t.mode)).Scan(&observed); err != nil {
		return time.Time{}, classifyPreCommitErrorV2(err)
	}
	observed = observed.UTC().Truncate(time.Microsecond)
	if observed.IsZero() || (!t.lastProtectedNow.IsZero() && observed.Before(t.lastProtectedNow)) {
		return time.Time{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	t.lastProtectedNow = observed
	return observed, nil
}

func (t *transactionV2) LookupSlot(
	ctx context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	if !t.usableV2() || ctx == nil || !t.policyLoaded || t.lookedUp {
		return finalityanchorexactledgerv2.SlotV2{}, ErrModeViolationV2
	}
	if err := t.requireKeyV2(key); err != nil {
		return finalityanchorexactledgerv2.SlotV2{}, err
	}
	var kind string
	var raw []byte
	err := t.db.QueryRow(ctx, lookupSlotSQLV2, t.principalID, t.idempotencyKey, string(t.mode)).Scan(&kind, &raw)
	if err != nil {
		return finalityanchorexactledgerv2.SlotV2{}, classifyPreCommitErrorV2(err)
	}
	t.lookedUp = true
	switch finalityanchorexactledgerv2.SlotKindV2(kind) {
	case finalityanchorexactledgerv2.SlotMissingV2:
		if len(raw) != 0 {
			return finalityanchorexactledgerv2.SlotV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
		}
		return finalityanchorexactledgerv2.MissingSlotV2(), nil
	case finalityanchorexactledgerv2.SlotRecordV2:
		record, parseErr := finalityanchorexactledgerv2.ParseCanonicalRecordV2(raw)
		if parseErr != nil {
			return finalityanchorexactledgerv2.SlotV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
		}
		return finalityanchorexactledgerv2.RecordSlotV2(record)
	case finalityanchorexactledgerv2.SlotTombstoneV2:
		tombstone, parseErr := finalityanchorexactledgerv2.ParseCanonicalTombstoneV2(raw)
		if parseErr != nil {
			return finalityanchorexactledgerv2.SlotV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
		}
		return finalityanchorexactledgerv2.TombstoneSlotV2(tombstone)
	default:
		return finalityanchorexactledgerv2.SlotV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
}

func (t *transactionV2) ReserveMissingKey(ctx context.Context, key finalityanchorexactledgerv2.KeyV2) error {
	if !t.usableV2() || ctx == nil || t.mode != ModeMutatorV2 || !t.policyLoaded || !t.lookedUp ||
		!t.loadedState || t.reserved || t.published {
		return ErrModeViolationV2
	}
	if err := t.requireKeyV2(key); err != nil {
		return err
	}
	var reserved bool
	if err := t.db.QueryRow(ctx, reserveSQLV2, t.principalID, t.idempotencyKey).Scan(&reserved); err != nil {
		return classifyPreCommitErrorV2(err)
	}
	if !reserved {
		return finalityanchorexactledgerv2.ErrStateCASConflict
	}
	t.reserved = true
	return nil
}

func (t *transactionV2) LoadStateForUpdate(ctx context.Context, namespace string) (finalityanchorexactledgerv2.StateV2, error) {
	if !t.usableV2() || ctx == nil || !t.policyLoaded || !t.lookedUp || t.loadedState || namespace == "" {
		return finalityanchorexactledgerv2.StateV2{}, ErrModeViolationV2
	}
	var raw []byte
	if err := t.db.QueryRow(ctx, loadStateSQLV2, t.principalID, string(t.mode), namespace).Scan(&raw); err != nil {
		return finalityanchorexactledgerv2.StateV2{}, classifyPreCommitErrorV2(err)
	}
	state, err := finalityanchorexactledgerv2.ParseCanonicalStateV2(raw)
	if err != nil {
		return finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	digest, err := state.SHA256V2()
	if err != nil {
		return finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.ErrStoreInvariant
	}
	t.loadedState = true
	t.stateNamespace = namespace
	t.beforeState = digest
	return state, nil
}

func (t *transactionV2) AssertStateVersionAncestor(
	ctx context.Context,
	historical finalityanchorexactledgerv2.StateV2,
	current finalityanchorexactledgerv2.StateV2,
) error {
	if !t.usableV2() || ctx == nil || !t.loadedState {
		return ErrModeViolationV2
	}
	historicalFields, historicalDigest, err := stateIdentityV2(historical)
	if err != nil {
		return err
	}
	currentFields, currentDigest, err := stateIdentityV2(current)
	if err != nil {
		return err
	}
	if historicalFields.StateNamespace != t.stateNamespace || currentFields.StateNamespace != t.stateNamespace ||
		currentDigest != t.beforeState || historicalFields.Sequence >= currentFields.Sequence {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	var ancestor bool
	err = t.db.QueryRow(
		ctx, ancestorSQLV2, t.principalID, string(t.mode), t.stateNamespace,
		int64(historicalFields.Sequence), historicalDigest, currentDigest,
	).Scan(&ancestor)
	if err != nil {
		return classifyPreCommitErrorV2(err)
	}
	if !ancestor {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return nil
}

func (t *transactionV2) Publish(
	ctx context.Context,
	before finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	transition finalityanchorexactledgerv2.TransitionV2,
) error {
	if !t.usableV2() || ctx == nil || t.mode != ModeMutatorV2 || !t.policyLoaded || !t.lookedUp ||
		!t.loadedState || !t.reserved || t.published {
		return ErrModeViolationV2
	}
	beforeFields, beforeDigest, err := stateIdentityV2(before)
	if err != nil {
		return err
	}
	afterFields, afterDigest, err := stateIdentityV2(after)
	if err != nil {
		return err
	}
	if beforeFields.StateNamespace != t.stateNamespace || afterFields.StateNamespace != t.stateNamespace ||
		beforeDigest != t.beforeState {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	recordKey, err := record.KeyV2()
	if err != nil || t.requireKeyV2(recordKey) != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	operation, err := record.OperationV2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	requestDigest, err := record.RequestSHA256V2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	beforeRaw, err := before.CanonicalCopyV2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	afterRaw, err := after.CanonicalCopyV2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	recordDigest, err := record.SHA256V2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	transitionRaw, err := transition.CanonicalCopyV2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	transitionDigest, err := transition.SHA256V2()
	if err != nil {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	var published bool
	err = t.db.QueryRow(
		ctx, publishSQLV2,
		t.principalID, t.idempotencyKey, t.stateNamespace, operation, requestDigest,
		int64(beforeFields.Sequence), beforeDigest, beforeRaw,
		int64(afterFields.Sequence), afterDigest, afterRaw,
		recordDigest, recordRaw,
		// transition is passed in a second fixed primitive because PostgreSQL has
		// a practical argument-count audit boundary; see publish_transition_v2.
	).Scan(&published)
	if err != nil {
		return classifyPreCommitErrorV2(err)
	}
	if !published {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	var transitionPublished bool
	err = t.db.QueryRow(
		ctx,
		"select "+CandidateSchemaV2+".publish_transition_v2($1, $2, $3, $4)",
		t.principalID, t.idempotencyKey, transitionDigest, transitionRaw,
	).Scan(&transitionPublished)
	if err != nil {
		return classifyPreCommitErrorV2(err)
	}
	if !transitionPublished {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	t.published = true
	return nil
}

func (t *transactionV2) requireKeyV2(key finalityanchorexactledgerv2.KeyV2) error {
	fields, err := key.FieldsV2()
	if err != nil || fields.PrincipalID != t.principalID || fields.IdempotencyKey != t.idempotencyKey {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return nil
}

func stateIdentityV2(state finalityanchorexactledgerv2.StateV2) (finalityanchorexactledgerv2.StateFieldsV2, string, error) {
	fields, err := state.FieldsV2()
	if err != nil || fields.Sequence > uint64(math.MaxInt64) {
		return finalityanchorexactledgerv2.StateFieldsV2{}, "", finalityanchorexactledgerv2.ErrStoreInvariant
	}
	digest, err := state.SHA256V2()
	if err != nil {
		return finalityanchorexactledgerv2.StateFieldsV2{}, "", finalityanchorexactledgerv2.ErrStoreInvariant
	}
	return fields, digest, nil
}

var _ finalityanchorexactledgerv2.TransactionV2 = (*transactionV2)(nil)
