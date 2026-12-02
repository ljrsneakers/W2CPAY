package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type memoryArmStoreV2 struct {
	mu                 sync.Mutex
	byIntent           map[string]ArmedFenceV2
	byEffect           map[string]string
	byRequest          map[string]string
	consumed           map[string]bool
	outerErr           error
	commitOnOuterError bool
	authorityMutator   func(*ProtectedArmAuthorityFieldsV2)
	afterCallback      func()
	calls              atomic.Int32
	deadlineNanos      atomic.Int64
}

type memoryArmTransactionV2 struct {
	store   *memoryArmStoreV2
	pending *ArmedFenceV2
}

func newMemoryArmStoreV2() *memoryArmStoreV2 {
	return &memoryArmStoreV2{
		byIntent: map[string]ArmedFenceV2{}, byEffect: map[string]string{}, byRequest: map[string]string{},
		consumed: map[string]bool{},
	}
}

func (store *memoryArmStoreV2) WithLinearizableFenceArm(
	ctx context.Context,
	_ FenceSpecV2,
	fn func(ArmTransactionV2) error,
) error {
	store.calls.Add(1)
	store.mu.Lock()
	defer store.mu.Unlock()
	if ctx == nil || fn == nil {
		return ErrStoreInvariantV2
	}
	if deadline, ok := ctx.Deadline(); ok {
		store.deadlineNanos.Store(time.Until(deadline).Nanoseconds())
	}
	tx := &memoryArmTransactionV2{store: store}
	if err := fn(tx); err != nil {
		return err
	}
	if store.afterCallback != nil {
		store.afterCallback()
	}
	if store.outerErr != nil {
		if store.commitOnOuterError {
			tx.commitV2()
		}
		return store.outerErr
	}
	tx.commitV2()
	return nil
}

func (tx *memoryArmTransactionV2) LoadCurrentArmAuthorityForUpdate(
	_ context.Context,
	spec FenceSpecV2,
) (ProtectedArmAuthorityV2, error) {
	fields, err := spec.FieldsV2()
	if err != nil {
		return ProtectedArmAuthorityV2{}, err
	}
	authority := ProtectedArmAuthorityFieldsV2{
		DurableIntentSHA256: fields.DurableIntentSHA256, IntentID: fields.IntentID,
		EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		WitnessNamespace: fields.WitnessNamespace, Operation: fields.Operation,
		IdempotencyKey: fields.IdempotencyKey, MutationRequestSHA256: fields.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: fields.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         fields.WitnessPolicyRevision,
		CurrentWitnessPolicySHA256:    digestFixtureV2([]byte("current-witness-policy")),
	}
	if tx.store.authorityMutator != nil {
		tx.store.authorityMutator(&authority)
	}
	return NewProtectedArmAuthorityV2(authority)
}

func (tx *memoryArmTransactionV2) InsertOrLoadArmedFence(
	_ context.Context,
	candidate ArmedFenceV2,
) (ArmSlotV2, error) {
	fields, err := candidate.FieldsV2()
	if err != nil {
		return ArmSlotV2{}, err
	}
	if tx.store.consumed[fields.IntentID] {
		return ArmSlotV2{}, ErrFenceConflictV2
	}
	if existing, ok := tx.store.byIntent[fields.IntentID]; ok {
		return NewExistingExactArmedSlotV2(existing)
	}
	requestKey := fields.PrincipalID + "\x00" + fields.IdempotencyKey
	if _, ok := tx.store.byEffect[fields.EffectID]; ok {
		return ArmSlotV2{}, ErrFenceConflictV2
	}
	if _, ok := tx.store.byRequest[requestKey]; ok {
		return ArmSlotV2{}, ErrFenceConflictV2
	}
	copyValue, err := ParseCanonicalArmedFenceV2(mustCanonicalArmedV2(candidate))
	if err != nil {
		return ArmSlotV2{}, err
	}
	tx.pending = &copyValue
	return NewKnownNewArmedSlotV2(copyValue)
}

func (tx *memoryArmTransactionV2) commitV2() {
	if tx.pending == nil {
		return
	}
	fields, _ := tx.pending.FieldsV2()
	requestKey := fields.PrincipalID + "\x00" + fields.IdempotencyKey
	tx.store.byIntent[fields.IntentID] = *tx.pending
	tx.store.byEffect[fields.EffectID] = fields.IntentID
	tx.store.byRequest[requestKey] = fields.IntentID
}

func selectorFixtureV2(suffix string) finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2 {
	return finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		DurableIntentSHA256: digestFixtureV2([]byte("intent-" + suffix)),
		IntentID:            "intent." + suffix, EffectID: digestFixtureV2([]byte("effect-" + suffix)),
		PrincipalID: "principal.primary", WitnessNamespace: "floor.primary",
		Operation: "prepare", IdempotencyKey: "idem." + suffix,
		MutationRequestSHA256:         digestFixtureV2([]byte("request-" + suffix)),
		WitnessEndpointManifestSHA256: digestFixtureV2([]byte("manifest-" + suffix)),
		WitnessPolicyRevision:         9,
	}
}

func mustFenceSpecFixtureV2(t *testing.T, suffix string) FenceSpecV2 {
	t.Helper()
	value, err := NewFenceSpecV2(selectorFixtureV2(suffix))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustArmEngineFixtureV2(t *testing.T, store TransactionalArmStoreV2) *ArmEngineV2 {
	t.Helper()
	engine, err := NewArmEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func armStatusFixtureV2(t *testing.T, result ArmResultV2) ArmStatusV2 {
	t.Helper()
	status, err := result.StatusV2()
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func mustCanonicalArmedV2(value ArmedFenceV2) []byte {
	raw, err := value.CanonicalCopyV2()
	if err != nil {
		panic(err)
	}
	return raw
}

func digestFixtureV2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func equalArmedFixtureV2(left, right ArmedFenceV2) bool {
	leftRaw, leftErr := left.CanonicalCopyV2()
	rightRaw, rightErr := right.CanonicalCopyV2()
	return leftErr == nil && rightErr == nil && bytes.Equal(leftRaw, rightRaw)
}

func requireNoArmedPermitFixtureV2(t *testing.T, result ArmResultV2) {
	t.Helper()
	if _, err := result.DispatchPermitV2(); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("unexpected permit error=%v", err)
	}
}

var _ TransactionalArmStoreV2 = (*memoryArmStoreV2)(nil)
var _ ArmTransactionV2 = (*memoryArmTransactionV2)(nil)
