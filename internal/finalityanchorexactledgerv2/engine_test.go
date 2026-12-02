package finalityanchorexactledgerv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
)

type ledgerFixtureV2 struct {
	now                time.Time
	keys               []ed25519.PrivateKey
	trustRaw           []byte
	trustPin           string
	principal          string
	currentRaw         []byte
	prepareRaw         []byte
	prepareRequestRaw  []byte
	prepareResponseRaw []byte
	prepareReceiptRaw  []byte
	prepareState       StateV2
	preparedState      StateV2
	nextRaw            []byte
	finalRequestRaw    []byte
	finalResponseRaw   []byte
	finalReceiptRaw    []byte
	finalState         StateV2
	policy             ProtectedVerificationV2
	call               AuthenticatedCallV2
	prepareCompletedAt time.Time
	finalCompletedAt   time.Time
}

func TestEngineExecuteReplayResolveAndHistoricalReplayV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, err := NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	var prepareFactoryCalls atomic.Int64
	prepareFactory := func(_ context.Context, before StateV2, request []byte, signing SigningContextV2) (ResultMaterialV2, error) {
		prepareFactoryCalls.Add(1)
		assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
		if !store.callbackActive || !sameStateV2(t, before, fixture.prepareState) ||
			!bytes.Equal(request, fixture.prepareRequestRaw) {
			t.Fatal("factory ran outside locked transaction or with mutable inputs")
		}
		return prepareMaterialV2(t, fixture), nil
	}
	applied, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw, prepareFactory)
	if err != nil || applied.KindV2() != OutcomeAppliedV2 || store.publishCount != 1 || prepareFactoryCalls.Load() != 1 {
		t.Fatalf("prepare apply: kind=%s publishes=%d calls=%d err=%v", applied.KindV2(), store.publishCount, prepareFactoryCalls.Load(), err)
	}
	appliedRecord, err := applied.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	response, _ := appliedRecord.ResponseCopyV2()
	receipt, _ := appliedRecord.SignedReceiptCopyV2()
	artifact, _ := appliedRecord.ArtifactCopyV2()
	if !bytes.Equal(response, fixture.prepareResponseRaw) || !bytes.Equal(receipt, fixture.prepareReceiptRaw) ||
		!bytes.Equal(artifact, fixture.prepareRaw) {
		t.Fatal("applied result lost exact bytes")
	}
	response[0] ^= 1
	secondResponse, _ := appliedRecord.ResponseCopyV2()
	if !bytes.Equal(secondResponse, fixture.prepareResponseRaw) {
		t.Fatal("record accessor exposed mutable bytes")
	}

	replayed, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw, func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error) {
		prepareFactoryCalls.Add(1)
		return ResultMaterialV2{}, errors.New("must not regenerate exact result")
	})
	if err != nil || replayed.KindV2() != OutcomeReplayV2 || store.publishCount != 1 || prepareFactoryCalls.Load() != 1 {
		t.Fatalf("same request replay: kind=%s publishes=%d calls=%d err=%v", replayed.KindV2(), store.publishCount, prepareFactoryCalls.Load(), err)
	}
	replayedRecord, _ := replayed.RecordV2()
	firstRaw, _ := appliedRecord.CanonicalCopyV2()
	secondRaw, _ := replayedRecord.CanonicalCopyV2()
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatal("same request did not return byte-identical record")
	}

	query, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := engine.Resolve(context.Background(), fixture.call, query)
	if err != nil || resolved.KindV2() != OutcomeReplayV2 || store.reserveCount != 1 {
		t.Fatalf("resolve exact: kind=%s reserves=%d err=%v", resolved.KindV2(), store.reserveCount, err)
	}

	store.protectedNow = fixture.finalCompletedAt
	finalized, err := engine.Execute(context.Background(), fixture.call, fixture.finalRequestRaw,
		func(_ context.Context, before StateV2, request []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.finalCompletedAt)
			if !sameStateV2(t, before, fixture.preparedState) || !bytes.Equal(request, fixture.finalRequestRaw) {
				t.Fatal("finalize factory did not receive authoritative prepared state")
			}
			return finalizeMaterialV2(t, fixture), nil
		})
	if err != nil || finalized.KindV2() != OutcomeAppliedV2 || store.publishCount != 2 {
		t.Fatalf("finalize apply: kind=%s publishes=%d err=%v", finalized.KindV2(), store.publishCount, err)
	}
	finalQuery, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.finalRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	finalReplay, err := engine.Resolve(context.Background(), fixture.call, finalQuery)
	if err != nil || finalReplay.KindV2() != OutcomeReplayV2 {
		t.Fatalf("finalize historical verifier replay: kind=%s err=%v", finalReplay.KindV2(), err)
	}
	// The current state is now later than the Prepare record's after state. The
	// immutable historical chain is reverified, not incorrectly required to be
	// equal to the latest state.
	historical, err := engine.Resolve(context.Background(), fixture.call, query)
	if err != nil || historical.KindV2() != OutcomeReplayV2 {
		t.Fatalf("historical prepare replay after finalize: kind=%s err=%v", historical.KindV2(), err)
	}
}

func TestEngineConflictGoneNotFoundUnavailableAndCASV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		}); err != nil {
		t.Fatal(err)
	}

	otherRequestRaw := mutateRequestIdentityV2(t, fixture.prepareRequestRaw, "request.other.prepare", "idem.primary.prepare")
	conflict, err := engine.Execute(context.Background(), fixture.call, otherRequestRaw, nil)
	if err != nil || conflict.KindV2() != OutcomeConflictV2 {
		t.Fatalf("key/body conflict: kind=%s err=%v", conflict.KindV2(), err)
	}
	missingRequestRaw := mutateRequestIdentityV2(t, fixture.prepareRequestRaw, "request.missing.prepare", "idem.missing.prepare")
	missingQuery, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(missingRequestRaw)
	missing, err := engine.Resolve(context.Background(), fixture.call, missingQuery)
	if err != nil || missing.KindV2() != OutcomeNotFoundV2 || store.reserveCount != 1 {
		t.Fatalf("linearizable missing: kind=%s reserves=%d err=%v", missing.KindV2(), store.reserveCount, err)
	}

	prepareKey := keyFromRequestV2(t, fixture, fixture.prepareRequestRaw)
	recordSlot := store.slots[keyStringV2(t, prepareKey)]
	record, _ := recordSlot.RecordV2()
	tombstone, err := TombstoneFromRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	store.slots[keyStringV2(t, prepareKey)], _ = TombstoneSlotV2(tombstone)
	prepareQuery, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	gone, err := engine.Resolve(context.Background(), fixture.call, prepareQuery)
	if err != nil || gone.KindV2() != OutcomeGoneV2 {
		t.Fatalf("tombstone gone: kind=%s err=%v", gone.KindV2(), err)
	}
	if _, err = gone.TombstoneV2(); err != nil {
		t.Fatal(err)
	}
	store.preCommitUnavailable = true
	unavailable, err := engine.Resolve(context.Background(), fixture.call, prepareQuery)
	if err != nil || unavailable.KindV2() != OutcomeUnavailableV2 {
		t.Fatalf("unavailable classification: kind=%s err=%v", unavailable.KindV2(), err)
	}
	store.preCommitUnavailable = false

	// This in-memory fake is explicitly only a deterministic simulation of the
	// TransactionalStore contract. The production contract requires a
	// cross-process database/consensus barrier, never this mutex.
	concurrentFixture := newLedgerFixtureV2(t)
	concurrentStore := newDeterministicStoreV2(concurrentFixture.prepareState, concurrentFixture.policy, concurrentFixture.prepareCompletedAt)
	concurrentEngine, _ := NewEngineV2(concurrentStore)
	requestA := concurrentFixture.prepareRequestRaw
	requestB := mutateRequestIdentityV2(t, requestA, "request.competing.prepare", "idem.competing.prepare")
	var wg sync.WaitGroup
	results := make(chan ResolveOutcomeV2, 2)
	errorsSeen := make(chan error, 2)
	for _, request := range [][]byte{requestA, requestB} {
		request := cloneBytesV2(request)
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, executeErr := concurrentEngine.Execute(context.Background(), concurrentFixture.call, request,
				func(_ context.Context, _ StateV2, canonical []byte, signing SigningContextV2) (ResultMaterialV2, error) {
					assertSigningContextStartedAtV2(t, signing, concurrentFixture.prepareCompletedAt)
					if bytes.Equal(canonical, concurrentFixture.prepareRequestRaw) {
						return prepareMaterialV2(t, concurrentFixture), nil
					}
					return remapPrepareMaterialRequestV2(t, concurrentFixture, canonical), nil
				})
			results <- result
			errorsSeen <- executeErr
		}()
	}
	wg.Wait()
	close(results)
	close(errorsSeen)
	for executeErr := range errorsSeen {
		if executeErr != nil {
			t.Fatal(executeErr)
		}
	}
	counts := map[OutcomeKindV2]int{}
	for result := range results {
		counts[result.KindV2()]++
	}
	if counts[OutcomeAppliedV2] != 1 || counts[OutcomeConflictV2] != 1 || concurrentStore.publishCount != 1 {
		t.Fatalf("competing state CAS: counts=%v publishes=%d", counts, concurrentStore.publishCount)
	}
}

func TestOneHundredIdenticalRequestsUseOneTransitionV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	material := prepareMaterialV2(t, fixture)
	var factories atomic.Int64
	results := make(chan ResolveOutcomeV2, 100)
	errorsSeen := make(chan error, 100)
	var wait sync.WaitGroup
	for index := 0; index < 100; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			outcome, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
				func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
					factories.Add(1)
					assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
					return material, nil
				})
			results <- outcome
			errorsSeen <- err
		}()
	}
	wait.Wait()
	close(results)
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
	kinds := map[OutcomeKindV2]int{}
	for outcome := range results {
		kinds[outcome.KindV2()]++
	}
	if kinds[OutcomeAppliedV2] != 1 || kinds[OutcomeReplayV2] != 99 || factories.Load() != 1 || store.publishCount != 1 {
		t.Fatalf("identical concurrency: kinds=%v factories=%d publishes=%d", kinds, factories.Load(), store.publishCount)
	}
}

func TestExhaustedStateNeverReservesOrInvokesFactoryV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	stateFields, _ := fixture.prepareState.FieldsV2()
	stateFields.Sequence = uint64(math.MaxInt64)
	exhaustedState := mustStateV2(t, stateFields)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(fixture.prepareRequestRaw)
	if err != nil {
		t.Fatal(err)
	}
	request.ExpectedStateSequence = uint64(math.MaxInt64)
	exhaustedRequestRaw := mustRequestV2(t, request)
	store := newDeterministicStoreV2(exhaustedState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	factoryCalls := 0
	for attempt := 0; attempt < 2; attempt++ {
		if _, executeErr := engine.Execute(context.Background(), fixture.call, exhaustedRequestRaw,
			func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error) {
				factoryCalls++
				return prepareMaterialV2(t, fixture), nil
			}); ClassOf(executeErr) != FailureInvariant {
			t.Fatalf("attempt %d exhausted state class: %v", attempt+1, executeErr)
		}
	}
	if factoryCalls != 0 || store.reserveCount != 0 || store.publishCount != 0 || len(store.slots) != 0 {
		t.Fatalf("exhausted state side effects: factory=%d reserve=%d publish=%d slots=%d",
			factoryCalls, store.reserveCount, store.publishCount, len(store.slots))
	}
}

func TestCanonicalOpaqueValuesAndNegativeBindingsV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	stateRaw, _ := fixture.prepareState.CanonicalCopyV2()
	state, err := ParseCanonicalStateV2(stateRaw)
	if err != nil || !sameStateV2(t, state, fixture.prepareState) {
		t.Fatalf("state round trip: %v", err)
	}
	stateRaw[0] ^= 1
	secondStateRaw, _ := state.CanonicalCopyV2()
	if secondStateRaw[0] != '{' {
		t.Fatal("state canonical copy leaked backing bytes")
	}
	if _, err = ParseCanonicalStateV2(append(secondStateRaw, '\n')); ClassOf(err) != FailureCanonical {
		t.Fatalf("trailing state class: %v", err)
	}
	if _, err = NewStateV2(StateFieldsV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty state class: %v", err)
	}
	if _, err = NewKeyV2(KeyFieldsV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty key class: %v", err)
	}
	if _, err = NewEngineV2(nil); ClassOf(err) != FailureInternal {
		t.Fatalf("nil engine class: %v", err)
	}

	material := prepareMaterialV2(t, fixture)
	snapshot, _ := material.snapshotV2()
	snapshot.responseRaw[0] ^= 1
	secondSnapshot, _ := material.snapshotV2()
	if !bytes.Equal(secondSnapshot.responseRaw, fixture.prepareResponseRaw) {
		t.Fatal("material snapshot leaked backing bytes")
	}
	badMaterial := ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.prepareRequestRaw, CanonicalResponseRaw: fixture.prepareResponseRaw,
		SignedReceiptRaw: fixture.prepareReceiptRaw, ArtifactRaw: append([]byte(nil), fixture.prepareRaw...),
		BeforeCheckpointRaw: fixture.currentRaw,
	}
	badMaterial.ArtifactRaw[0] ^= 1
	if _, err = NewResultMaterialV2(badMaterial); ClassOf(err) != FailureBinding {
		t.Fatalf("artifact substitution class: %v", err)
	}
	badPolicy := ProtectedVerificationFieldsV2{}
	if _, err = NewProtectedVerificationV2(badPolicy); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty policy class: %v", err)
	}

	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	wrongPolicy := policyFieldsV2(fixture)
	wrongPolicy.AuthorizedPrincipalBindingSHA256 = ordinarySHA256V2([]byte("wrong-principal"))
	protected, _ := NewProtectedVerificationV2(wrongPolicy)
	store.policy = protected
	if _, err = engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw, nil); ClassOf(err) != FailureBinding {
		t.Fatalf("protected principal mismatch: %v", err)
	}
	staleFields := policyFieldsV2(fixture)
	staleFields.MinimumStateSequence = 42
	stale, _ := NewProtectedVerificationV2(staleFields)
	store.policy = stale
	result, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil || result.KindV2() != OutcomeConflictV2 {
		t.Fatalf("rollback floor conflict: kind=%s err=%v", result.KindV2(), err)
	}

	if _, err = (ResolveOutcomeV2{}).RecordV2(); ClassOf(err) != FailureInvariant {
		t.Fatalf("empty outcome record: %v", err)
	}
	if _, err = (ResolveOutcomeV2{}).TombstoneV2(); ClassOf(err) != FailureInvariant {
		t.Fatalf("empty outcome tombstone: %v", err)
	}
	if ClassOf(errors.New("other")) != FailureInternal {
		t.Fatal("unknown errors must fail internal")
	}
}

// deterministicStoreV2 is a test-only simulation of the documented Store
// contract. Its mutex is not, and is never presented as, a cross-process
// implementation. The callback sees one committed snapshot and staged writes
// become visible together only after a nil callback result.
type deterministicStoreV2 struct {
	mu                        sync.Mutex
	state                     StateV2
	policy                    ProtectedVerificationV2
	slots                     map[string]SlotV2
	transitions               map[string]TransitionV2
	stateParents              map[string]string
	publishCount              int
	reserveCount              int
	preCommitUnavailable      bool
	commitUnknownAfterPublish bool
	callbackActive            bool
	protectedNow              time.Time
	clockValues               []time.Time
	clockErrors               map[int]error
	clockReadIndex            int
}

func newDeterministicStoreV2(state StateV2, policy ProtectedVerificationV2, protectedNow time.Time) *deterministicStoreV2 {
	return &deterministicStoreV2{
		state: state, policy: policy, slots: map[string]SlotV2{},
		transitions: map[string]TransitionV2{}, stateParents: map[string]string{}, protectedNow: protectedNow,
		clockErrors: map[int]error{},
	}
}

func (store *deterministicStoreV2) replacePolicyV2(policy ProtectedVerificationV2, attempting chan<- struct{}) {
	if attempting != nil {
		close(attempting)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.policy = policy
}

func (store *deterministicStoreV2) WithLinearizableKeyTransaction(
	ctx context.Context,
	key KeyV2,
	fn func(TransactionV2) error,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.preCommitUnavailable {
		return ErrPreCommitUnavailable
	}
	if ctx.Err() != nil {
		return ErrPreCommitUnavailable
	}
	tx := &deterministicTxV2{store: store, key: key, state: store.state}
	store.callbackActive = true
	err := fn(tx)
	store.callbackActive = false
	if err != nil {
		return err
	}
	if tx.reserved && !tx.published {
		return ErrStoreInvariant
	}
	if tx.published {
		beforeDigest, _ := tx.state.SHA256V2()
		afterDigest, _ := tx.next.SHA256V2()
		store.state = tx.next
		store.slots[keyStringV2(nil, key)], _ = RecordSlotV2(tx.record)
		digest, _ := tx.transition.SHA256V2()
		store.transitions[digest] = tx.transition
		store.stateParents[afterDigest] = beforeDigest
		store.publishCount++
		if store.commitUnknownAfterPublish {
			store.commitUnknownAfterPublish = false
			return ErrCommitUnknown
		}
	}
	return nil
}

type deterministicTxV2 struct {
	store      *deterministicStoreV2
	key        KeyV2
	state      StateV2
	reserved   bool
	policyRead bool
	stateRead  bool
	published  bool
	next       StateV2
	record     RecordV2
	transition TransitionV2
}

func (tx *deterministicTxV2) LoadProtectedVerificationForShare(_ context.Context, call AuthenticatedCallV2) (ProtectedVerificationV2, error) {
	callFields, err := call.snapshotV2()
	policyFields, _, policyErr := tx.store.policy.snapshotV2()
	if err != nil || policyErr != nil || callFields.PrincipalID != policyFields.PrincipalID {
		return ProtectedVerificationV2{}, ErrStoreInvariant
	}
	tx.policyRead = true
	return tx.store.policy, nil
}

func (tx *deterministicTxV2) ProtectedNow(_ context.Context) (time.Time, error) {
	if !tx.policyRead {
		return time.Time{}, ErrStoreInvariant
	}
	index := tx.store.clockReadIndex
	tx.store.clockReadIndex++
	if err := tx.store.clockErrors[index]; err != nil {
		return time.Time{}, err
	}
	if index < len(tx.store.clockValues) {
		value := tx.store.clockValues[index]
		return value, nil
	}
	return tx.store.protectedNow, nil
}

func (tx *deterministicTxV2) LookupSlot(_ context.Context, key KeyV2) (SlotV2, error) {
	if !sameKeyV2(key, tx.key) {
		return SlotV2{}, ErrStoreInvariant
	}
	if slot, exists := tx.store.slots[keyStringV2(nil, key)]; exists {
		return slot, nil
	}
	return MissingSlotV2(), nil
}

func (tx *deterministicTxV2) ReserveMissingKey(_ context.Context, key KeyV2) error {
	if tx.reserved || !sameKeyV2(key, tx.key) {
		return ErrStoreInvariant
	}
	if _, exists := tx.store.slots[keyStringV2(nil, key)]; exists {
		return ErrStoreInvariant
	}
	tx.reserved = true
	tx.store.reserveCount++
	return nil
}

func (tx *deterministicTxV2) LoadStateForUpdate(_ context.Context, namespace string) (StateV2, error) {
	fields, err := tx.state.FieldsV2()
	if err != nil || fields.StateNamespace != namespace {
		return StateV2{}, ErrStoreInvariant
	}
	tx.stateRead = true
	return tx.state, nil
}

func (tx *deterministicTxV2) AssertStateVersionAncestor(_ context.Context, historical, current StateV2) error {
	historicalDigest, historicalErr := historical.SHA256V2()
	currentDigest, currentErr := current.SHA256V2()
	if !tx.policyRead || historicalErr != nil || currentErr != nil {
		return ErrStoreInvariant
	}
	for currentDigest != historicalDigest {
		parent, exists := tx.store.stateParents[currentDigest]
		if !exists {
			return ErrStoreInvariant
		}
		currentDigest = parent
	}
	return nil
}

func (tx *deterministicTxV2) Publish(
	_ context.Context,
	expected StateV2,
	next StateV2,
	record RecordV2,
	transition TransitionV2,
) error {
	if !tx.policyRead || !tx.reserved || !tx.stateRead || tx.published || !sameStateV2(nil, expected, tx.state) {
		return ErrStoreInvariant
	}
	before, after, err := record.statesV2()
	if err != nil || !sameStateV2(nil, before, expected) || !sameStateV2(nil, after, next) {
		return ErrStoreInvariant
	}
	recordKey, err := record.KeyV2()
	if err != nil || !sameKeyV2(recordKey, tx.key) {
		return ErrStoreInvariant
	}
	recordTransitionRaw, _ := decodeStrictBase64V2(record.document.TransitionBase64, false)
	transitionRaw, _ := transition.CanonicalCopyV2()
	if !bytes.Equal(recordTransitionRaw, transitionRaw) {
		return ErrStoreInvariant
	}
	tx.next, tx.record, tx.transition, tx.published = next, record, transition, true
	return nil
}

func newLedgerFixtureV2(t *testing.T) ledgerFixtureV2 {
	t.Helper()
	now := time.Date(2026, 8, 9, 3, 4, 30, 0, time.UTC)
	prepareCompletedAt := now.Add(-3 * time.Minute)
	finalCompletedAt := now.Add(-30 * time.Second)
	keys := []ed25519.PrivateKey{
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)),
		ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)),
	}
	witnessKeys := make([]finalityflooranchor.WitnessKeyV1, len(keys))
	for index, key := range keys {
		suffix := string(rune('a' + index))
		witnessKeys[index] = finalityflooranchor.WitnessKeyV1{
			KeyID: "key." + suffix, OperatorID: "operator." + suffix, TrustRootID: "root." + suffix,
			Algorithm: finalityflooranchor.AlgorithmV1,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
			NotBefore: formatTimeV2(now.Add(-2 * time.Hour)), ExpiresAt: formatTimeV2(now.Add(2 * time.Hour)),
		}
	}
	trust := finalityflooranchor.TrustV1{
		Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary",
		Sequence: 7, Threshold: 2, IssuedAt: formatTimeV2(now.Add(-3 * time.Hour)),
		NotBefore: formatTimeV2(now.Add(-2 * time.Hour)), ExpiresAt: formatTimeV2(now.Add(2 * time.Hour)), Keys: witnessKeys,
	}
	trustRaw := mustTrustV2(t, trust)
	trustPin := ordinarySHA256V2(trustRaw)
	current := signCheckpointV2(t, finalityflooranchor.CheckpointV1{
		Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		Epoch: 41, FloorSHA256: ordinarySHA256V2([]byte("floor-41")),
		PreviousCheckpointSHA256: ordinarySHA256V2([]byte("checkpoint-40")), PrepareSHA256: ordinarySHA256V2([]byte("prepare-40")),
		IssuedAt: formatTimeV2(now.Add(-15 * time.Minute)), ExpiresAt: formatTimeV2(now.Add(45 * time.Minute)),
	}, keys)
	currentRaw := mustCheckpointV2(t, current)
	checkpointDigest := ordinarySHA256V2(currentRaw)
	principal := ordinarySHA256V2([]byte("opaque-principal-audience-128bit-minimum"))
	pendingStateDigest := ordinarySHA256V2([]byte("canonical-pending-state"))
	prepareEvidence := finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2, TransitionOperation: "commit-bundle",
		CurrentEpoch: 41, NextEpoch: 42, CurrentFloorSHA256: current.FloorSHA256,
		NextFloorSHA256: ordinarySHA256V2([]byte("floor-42")), HandoffReceiptSHA256: ordinarySHA256V2([]byte("handoff")),
		PendingStateSHA256: pendingStateDigest,
	}
	prepareEvidenceRaw := mustPrepareEvidenceV2(t, prepareEvidence)
	prepareRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.primary.prepare",
		IdempotencyKey: "idem.primary.prepare", Operation: finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: "floor.primary", PrincipalBindingSHA256: principal, ExpectedStateSequence: 41,
		ExpectedCheckpointSHA256: checkpointDigest, ExpectedPendingPrepareSHA256: zeroDigestV2,
		EvidenceSchema: finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256: ordinarySHA256V2(prepareEvidenceRaw), Evidence: prepareEvidenceRaw,
	}
	prepareRequestRaw := mustRequestV2(t, prepareRequest)
	prepare := signPrepareV2(t, finalityflooranchor.PrepareV1{
		Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		CurrentCheckpointSHA256: checkpointDigest, CurrentEpoch: 41, CurrentFloorSHA256: current.FloorSHA256,
		NextEpoch: 42, NextFloorSHA256: prepareEvidence.NextFloorSHA256,
		HandoffReceiptSHA256: prepareEvidence.HandoffReceiptSHA256, Operation: prepareEvidence.TransitionOperation,
		Nonce:    base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		IssuedAt: formatTimeV2(now.Add(-4 * time.Minute)), ExpiresAt: formatTimeV2(now.Add(30 * time.Second)),
	}, keys)
	prepareRaw := mustPrepareV2(t, prepare)
	prepareDigest := ordinarySHA256V2(prepareRaw)
	prepareRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(prepareRequestRaw)
	prepareResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: prepareRequest.RequestID,
		IdempotencyKey: prepareRequest.IdempotencyKey, Operation: prepareRequest.Operation,
		MutationRequestSHA256: prepareRequestDigest, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(prepareRaw), WitnessStateSequence: 42,
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: prepareDigest,
	}
	prepareResponseRaw := mustResponseV2(t, prepareResponse)
	prepareReceipt := signReceiptV2(t, finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              trust.WitnessSetID, AnchorTrustStoreSHA256: trustPin, AnchorTrustSequence: trust.Sequence,
		StateNamespace: prepareRequest.StateNamespace, PrincipalBindingSHA256: principal, AuthorizationGeneration: 3,
		RequestID: prepareRequest.RequestID, IdempotencyKey: prepareRequest.IdempotencyKey,
		MutationOperation: prepareRequest.Operation, TransitionOperation: prepareEvidence.TransitionOperation,
		MutationRequestSHA256: prepareRequestDigest, RequestEvidenceSchema: prepareRequest.EvidenceSchema,
		RequestEvidenceSHA256: prepareRequest.EvidenceSHA256, ArtifactType: prepareResponse.ArtifactType,
		ArtifactSHA256: prepareDigest, BeforeStateSequence: 41, AfterStateSequence: 42,
		BeforeCurrentCheckpointSHA256: checkpointDigest, BeforePendingPrepareSHA256: zeroDigestV2,
		BeforePendingStateSHA256: zeroDigestV2, BeforePendingTransitionOperation: "",
		AfterCurrentCheckpointSHA256: checkpointDigest, AfterPendingPrepareSHA256: prepareDigest,
		AfterPendingStateSHA256:         pendingStateDigest,
		AfterPendingTransitionOperation: prepareEvidence.TransitionOperation,
		CompletedAt:                     formatTimeV2(prepareCompletedAt),
	}, keys)
	prepareReceiptRaw := mustReceiptV2(t, prepareReceipt)
	prepareState := mustStateV2(t, StateFieldsV2{
		StateNamespace: prepareRequest.StateNamespace, Sequence: 41,
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: zeroDigestV2,
		PendingStateSHA256: zeroDigestV2, PendingTransitionOperation: "",
	})
	preparedState := mustStateV2(t, StateFieldsV2{
		StateNamespace: prepareRequest.StateNamespace, Sequence: 42,
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: prepareDigest,
		PendingStateSHA256: pendingStateDigest, PendingTransitionOperation: prepareEvidence.TransitionOperation,
	})

	next := signCheckpointV2(t, finalityflooranchor.CheckpointV1{
		Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: trust.WitnessSetID,
		Epoch: 42, FloorSHA256: prepare.NextFloorSHA256, PreviousCheckpointSHA256: checkpointDigest,
		PrepareSHA256: prepareDigest, IssuedAt: formatTimeV2(now.Add(-2 * time.Minute)),
		ExpiresAt: formatTimeV2(now.Add(45 * time.Minute)),
	}, keys)
	nextRaw := mustCheckpointV2(t, next)
	nextDigest := ordinarySHA256V2(nextRaw)
	finalEvidence := finalityanchorexactresultv2.FinalizeEvidenceV2{
		Schema: finalityanchorexactresultv2.FinalizeEvidenceSchemaV2, ExpectedPrepareSHA256: prepareDigest,
		PendingStateSHA256: pendingStateDigest, NextEpoch: 42,
		NextFloorSHA256: prepare.NextFloorSHA256,
	}
	finalEvidenceRaw := mustFinalizeEvidenceV2(t, finalEvidence)
	finalRequest := finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.primary.finalize",
		IdempotencyKey: "idem.primary.finalize", Operation: finalityanchorexactresultv2.OperationFinalize,
		StateNamespace: prepareRequest.StateNamespace, PrincipalBindingSHA256: principal, ExpectedStateSequence: 42,
		ExpectedCheckpointSHA256: checkpointDigest, ExpectedPendingPrepareSHA256: prepareDigest,
		EvidenceSchema: finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		EvidenceSHA256: ordinarySHA256V2(finalEvidenceRaw), Evidence: finalEvidenceRaw,
	}
	finalRequestRaw := mustRequestV2(t, finalRequest)
	finalRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(finalRequestRaw)
	finalResponse := finalityanchorexactresultv2.ResponseV2{
		Schema: finalityanchorexactresultv2.ResponseSchemaV2, RequestID: finalRequest.RequestID,
		IdempotencyKey: finalRequest.IdempotencyKey, Operation: finalRequest.Operation,
		MutationRequestSHA256: finalRequestDigest, Status: finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.CheckpointSchemaV1, ArtifactSHA256: nextDigest,
		ArtifactBase64: base64.RawURLEncoding.EncodeToString(nextRaw), WitnessStateSequence: 43,
		CurrentCheckpointSHA256: nextDigest, PendingPrepareSHA256: zeroDigestV2,
	}
	finalResponseRaw := mustResponseV2(t, finalResponse)
	finalReceipt := signReceiptV2(t, finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              trust.WitnessSetID, AnchorTrustStoreSHA256: trustPin, AnchorTrustSequence: trust.Sequence,
		StateNamespace: finalRequest.StateNamespace, PrincipalBindingSHA256: principal, AuthorizationGeneration: 3,
		RequestID: finalRequest.RequestID, IdempotencyKey: finalRequest.IdempotencyKey,
		MutationOperation: finalRequest.Operation, TransitionOperation: prepare.Operation,
		MutationRequestSHA256: finalRequestDigest, RequestEvidenceSchema: finalRequest.EvidenceSchema,
		RequestEvidenceSHA256: finalRequest.EvidenceSHA256, ArtifactType: finalResponse.ArtifactType,
		ArtifactSHA256: nextDigest, BeforeStateSequence: 42, AfterStateSequence: 43,
		BeforeCurrentCheckpointSHA256: checkpointDigest, BeforePendingPrepareSHA256: prepareDigest,
		BeforePendingStateSHA256:         pendingStateDigest,
		BeforePendingTransitionOperation: prepare.Operation,
		AfterCurrentCheckpointSHA256:     nextDigest, AfterPendingPrepareSHA256: zeroDigestV2,
		AfterPendingStateSHA256: zeroDigestV2, AfterPendingTransitionOperation: "",
		CompletedAt: formatTimeV2(finalCompletedAt),
	}, keys)
	finalReceiptRaw := mustReceiptV2(t, finalReceipt)
	finalState := mustStateV2(t, StateFieldsV2{
		StateNamespace: finalRequest.StateNamespace, Sequence: 43,
		CurrentCheckpointSHA256: nextDigest, PendingPrepareSHA256: zeroDigestV2,
		PendingStateSHA256: zeroDigestV2, PendingTransitionOperation: "",
	})
	fixture := ledgerFixtureV2{
		now: now, keys: keys, trustRaw: trustRaw, trustPin: trustPin, principal: principal,
		currentRaw: currentRaw, prepareRaw: prepareRaw, prepareRequestRaw: prepareRequestRaw,
		prepareResponseRaw: prepareResponseRaw, prepareReceiptRaw: prepareReceiptRaw,
		prepareState: prepareState, preparedState: preparedState, nextRaw: nextRaw,
		finalRequestRaw: finalRequestRaw, finalResponseRaw: finalResponseRaw,
		finalReceiptRaw: finalReceiptRaw, finalState: finalState,
		prepareCompletedAt: prepareCompletedAt, finalCompletedAt: finalCompletedAt,
	}
	fixture.policy = mustPolicyV2(t, policyFieldsV2(fixture))
	fixture.call = mustAuthenticatedCallV2(t, AuthenticatedCallFieldsV2{PrincipalID: "principal.primary"})
	return fixture
}

func policyFieldsV2(fixture ledgerFixtureV2) ProtectedVerificationFieldsV2 {
	return ProtectedVerificationFieldsV2{
		PrincipalID: "principal.primary", AuthorizedStateNamespace: "floor.primary",
		AuthorizedPrincipalBindingSHA256: fixture.principal, CurrentAuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: 7, MinimumStateSequence: 41,
		TrustRaw: fixture.trustRaw, TrustPin: fixture.trustPin,
	}
}

func prepareMaterialV2(t *testing.T, fixture ledgerFixtureV2) ResultMaterialV2 {
	t.Helper()
	value, err := NewResultMaterialV2(ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.prepareRequestRaw, CanonicalResponseRaw: fixture.prepareResponseRaw,
		SignedReceiptRaw: fixture.prepareReceiptRaw, ArtifactRaw: fixture.prepareRaw,
		BeforeCheckpointRaw: fixture.currentRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func prepareMaterialCompletedAtV2(t *testing.T, fixture ledgerFixtureV2, completedAt time.Time) ResultMaterialV2 {
	t.Helper()
	receipt, err := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(fixture.prepareReceiptRaw)
	if err != nil {
		t.Fatal(err)
	}
	receipt.CompletedAt = formatTimeV2(completedAt)
	receipt = signReceiptV2(t, receipt, fixture.keys)
	receiptRaw := mustReceiptV2(t, receipt)
	value, err := NewResultMaterialV2(ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.prepareRequestRaw, CanonicalResponseRaw: fixture.prepareResponseRaw,
		SignedReceiptRaw: receiptRaw, ArtifactRaw: fixture.prepareRaw, BeforeCheckpointRaw: fixture.currentRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func finalizeMaterialV2(t *testing.T, fixture ledgerFixtureV2) ResultMaterialV2 {
	t.Helper()
	value, err := NewResultMaterialV2(ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.finalRequestRaw, CanonicalResponseRaw: fixture.finalResponseRaw,
		SignedReceiptRaw: fixture.finalReceiptRaw, ArtifactRaw: fixture.nextRaw,
		BeforeCheckpointRaw: fixture.currentRaw, BeforePrepareRaw: fixture.prepareRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func remapPrepareMaterialRequestV2(t *testing.T, fixture ledgerFixtureV2, requestRaw []byte) ResultMaterialV2 {
	t.Helper()
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	response, _ := finalityanchorexactresultv2.ParseCanonicalResponseV2(fixture.prepareResponseRaw)
	response.RequestID, response.IdempotencyKey, response.MutationRequestSHA256 = request.RequestID, request.IdempotencyKey, digest
	responseRaw := mustResponseV2(t, response)
	receipt, _ := finalityanchorsignedresultv2.ParseCanonicalSignedResultReceiptV2(fixture.prepareReceiptRaw)
	receipt.RequestID, receipt.IdempotencyKey, receipt.MutationRequestSHA256 = request.RequestID, request.IdempotencyKey, digest
	receipt = signReceiptV2(t, receipt, fixture.keys)
	receiptRaw := mustReceiptV2(t, receipt)
	value, err := NewResultMaterialV2(ResultMaterialFieldsV2{
		CanonicalRequestRaw: requestRaw, CanonicalResponseRaw: responseRaw, SignedReceiptRaw: receiptRaw,
		ArtifactRaw: fixture.prepareRaw, BeforeCheckpointRaw: fixture.currentRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mutateRequestIdentityV2(t *testing.T, raw []byte, requestID, idempotencyKey string) []byte {
	t.Helper()
	value, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	value.RequestID, value.IdempotencyKey = requestID, idempotencyKey
	return mustRequestV2(t, value)
}

func keyFromRequestV2(t *testing.T, fixture ledgerFixtureV2, raw []byte) KeyV2 {
	t.Helper()
	request, _ := finalityanchorexactresultv2.ParseCanonicalRequestV2(raw)
	key, err := NewKeyV2(KeyFieldsV2{PrincipalID: policyFieldsV2(fixture).PrincipalID, IdempotencyKey: request.IdempotencyKey})
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sameKeyV2(left, right KeyV2) bool {
	leftFields, leftErr := left.FieldsV2()
	rightFields, rightErr := right.FieldsV2()
	return leftErr == nil && rightErr == nil && leftFields == rightFields
}

func keyStringV2(t *testing.T, key KeyV2) string {
	if t != nil {
		t.Helper()
	}
	fields, err := key.FieldsV2()
	if err != nil {
		if t != nil {
			t.Fatal(err)
		}
		return ""
	}
	return fields.PrincipalID + "\x00" + fields.IdempotencyKey
}

func sameStateV2(t *testing.T, left, right StateV2) bool {
	if t != nil {
		t.Helper()
	}
	leftRaw, leftErr := left.CanonicalCopyV2()
	rightRaw, rightErr := right.CanonicalCopyV2()
	return leftErr == nil && rightErr == nil && bytes.Equal(leftRaw, rightRaw)
}

func mustPolicyV2(t *testing.T, fields ProtectedVerificationFieldsV2) ProtectedVerificationV2 {
	t.Helper()
	value, err := NewProtectedVerificationV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustAuthenticatedCallV2(t *testing.T, fields AuthenticatedCallFieldsV2) AuthenticatedCallV2 {
	t.Helper()
	value, err := NewAuthenticatedCallV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustStateV2(t *testing.T, fields StateFieldsV2) StateV2 {
	t.Helper()
	value, err := NewStateV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func signReceiptV2(t *testing.T, value finalityanchorsignedresultv2.SignedResultReceiptV2, keys []ed25519.PrivateKey) finalityanchorsignedresultv2.SignedResultReceiptV2 {
	t.Helper()
	value.Signatures = nil
	preimage, err := finalityanchorsignedresultv2.SigningPreimageV2(value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signatures = make([]finalityanchorsignedresultv2.SignedResultReceiptSignatureV2, 2)
	for index := 0; index < 2; index++ {
		value.Signatures[index] = finalityanchorsignedresultv2.SignedResultReceiptSignatureV2{
			KeyID:     "key." + string(rune('a'+index)),
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[index], preimage)),
		}
	}
	return value
}

func signCheckpointV2(t *testing.T, value finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) finalityflooranchor.CheckpointV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(value)
	preimage := append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesV2(keys, preimage)
	return value
}

func signPrepareV2(t *testing.T, value finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) finalityflooranchor.PrepareV1 {
	t.Helper()
	value.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(value)
	preimage := append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...)
	value.Signatures = artifactSignaturesV2(keys, preimage)
	return value
}

func artifactSignaturesV2(keys []ed25519.PrivateKey, preimage []byte) []finalityflooranchor.SignatureV1 {
	values := make([]finalityflooranchor.SignatureV1, 2)
	for index := range values {
		values[index] = finalityflooranchor.SignatureV1{KeyID: "key." + string(rune('a'+index)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(keys[index], preimage))}
	}
	return values
}

func mustTrustV2(t *testing.T, value finalityflooranchor.TrustV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalTrustV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustCheckpointV2(t *testing.T, value finalityflooranchor.CheckpointV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalCheckpointV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustPrepareV2(t *testing.T, value finalityflooranchor.PrepareV1) []byte {
	t.Helper()
	raw, err := finalityflooranchor.CanonicalPrepareV1(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustPrepareEvidenceV2(t *testing.T, value finalityanchorexactresultv2.PrepareEvidenceV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustFinalizeEvidenceV2(t *testing.T, value finalityanchorexactresultv2.FinalizeEvidenceV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustRequestV2(t *testing.T, value finalityanchorexactresultv2.RequestV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalRequestV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustResponseV2(t *testing.T, value finalityanchorexactresultv2.ResponseV2) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.CanonicalResponseV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustReceiptV2(t *testing.T, value finalityanchorsignedresultv2.SignedResultReceiptV2) []byte {
	t.Helper()
	raw, err := finalityanchorsignedresultv2.CanonicalSignedResultReceiptV2(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func formatTimeV2(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000000Z") }

func TestStrictBase64AndSlotFailuresV2(t *testing.T) {
	if _, err := decodeStrictBase64V2("=", false); err == nil {
		t.Fatal("padded/invalid base64 accepted")
	}
	if _, err := decodeStrictBase64V2("", true); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeStrictBase64V2(strings.Repeat("a", MaximumDocumentV2*2+1), false); err == nil {
		t.Fatal("oversize base64 accepted")
	}
	if _, err := MissingSlotV2().RecordV2(); ClassOf(err) != FailureInvariant {
		t.Fatalf("missing slot record: %v", err)
	}
	if _, err := MissingSlotV2().TombstoneV2(); ClassOf(err) != FailureInvariant {
		t.Fatalf("missing slot tombstone: %v", err)
	}
}

func TestPersistenceRoundTripsAndAccessorFailuresV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	outcome, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil {
		t.Fatal(err)
	}
	record, _ := outcome.RecordV2()
	operation, err := record.OperationV2()
	if err != nil || operation != finalityanchorexactresultv2.OperationPrepare {
		t.Fatalf("operation accessor: %s %v", operation, err)
	}
	requestDigest, err := record.RequestSHA256V2()
	wantRequestDigest, _ := finalityanchorexactresultv2.MutationRequestSHA256(fixture.prepareRequestRaw)
	if err != nil || requestDigest != wantRequestDigest {
		t.Fatalf("request digest accessor: %s %v", requestDigest, err)
	}
	if _, err = record.KeyV2(); err != nil {
		t.Fatal(err)
	}
	recordRaw, _ := record.CanonicalCopyV2()
	parsedRecord, err := ParseCanonicalRecordV2(recordRaw)
	if err != nil {
		t.Fatal(err)
	}
	parsedRaw, _ := parsedRecord.CanonicalCopyV2()
	if !bytes.Equal(parsedRaw, recordRaw) {
		t.Fatal("record canonical round trip drift")
	}
	transitionRaw, _ := decodeStrictBase64V2(record.document.TransitionBase64, false)
	transition, err := ParseCanonicalTransitionV2(transitionRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = transition.CanonicalCopyV2(); err != nil {
		t.Fatal(err)
	}
	if _, err = transition.SHA256V2(); err != nil {
		t.Fatal(err)
	}
	beforeFields, _ := fixture.prepareState.FieldsV2()
	afterFields, _ := fixture.preparedState.FieldsV2()
	if !transitionStateTupleMatchesV2(transition.document, beforeFields, afterFields) {
		t.Fatal("transition omitted the authoritative before/after pending tuple")
	}
	tamperedTransitionDocument := transition.document
	tamperedTransitionDocument.AfterPendingStateSHA256 = ordinarySHA256V2([]byte("different-pending-state"))
	tamperedTransition, err := makeTransitionV2(tamperedTransitionDocument)
	if err != nil {
		t.Fatal(err)
	}
	tamperedTransitionRaw, _ := tamperedTransition.CanonicalCopyV2()
	tamperedTransitionDigest, _ := tamperedTransition.SHA256V2()
	tamperedRecordDocument := record.document
	tamperedRecordDocument.TransitionSHA256 = tamperedTransitionDigest
	tamperedRecordDocument.TransitionBase64 = encodeBase64V2(tamperedTransitionRaw)
	tamperedRecordRaw, _ := marshalCanonicalV2(tamperedRecordDocument)
	if _, err = ParseCanonicalRecordV2(tamperedRecordRaw); ClassOf(err) != FailureBinding {
		t.Fatalf("record accepted transition pending tuple different from exact states: %v", err)
	}
	maxTransitionDocument := transition.document
	maxTransitionDocument.BeforeStateSequence = uint64(math.MaxInt64) - 1
	maxTransitionDocument.AfterStateSequence = uint64(math.MaxInt64)
	if _, err = makeTransitionV2(maxTransitionDocument); err != nil {
		t.Fatalf("MaxInt64 transition boundary rejected: %v", err)
	}
	maxTransitionDocument.AfterStateSequence = uint64(math.MaxInt64) + 1
	if _, err = makeTransitionV2(maxTransitionDocument); ClassOf(err) != FailureCanonical {
		t.Fatalf("transition sequence above MaxInt64 accepted: %v", err)
	}
	tombstone, err := TombstoneFromRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	tombstoneRaw, err := tombstone.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	parsedTombstone, err := ParseCanonicalTombstoneV2(tombstoneRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parsedTombstone.SHA256V2(); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]func() error{
		"state": func() error {
			_, parseErr := ParseCanonicalStateV2(append(mustStateRawV2(t, fixture.prepareState), '\n'))
			return parseErr
		},
		"transition": func() error { _, parseErr := ParseCanonicalTransitionV2(append(transitionRaw, '\n')); return parseErr },
		"record":     func() error { _, parseErr := ParseCanonicalRecordV2(append(recordRaw, '\n')); return parseErr },
		"tombstone":  func() error { _, parseErr := ParseCanonicalTombstoneV2(append(tombstoneRaw, '\n')); return parseErr },
	} {
		t.Run(name, func(t *testing.T) {
			if ClassOf(check()) != FailureCanonical {
				t.Fatal("noncanonical persistence value accepted")
			}
		})
	}
	if _, err = makeTransitionV2(transitionDocumentV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty transition: %v", err)
	}
	if _, err = makeTombstoneV2(tombstoneDocumentV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("empty tombstone: %v", err)
	}
	if (&Failure{Class: FailureBinding}).Error() == "" {
		t.Fatal("failure string is empty")
	}

	brokenRecord := record
	brokenRecord.seal = zeroDigestV2
	if _, err = brokenRecord.OperationV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("broken record operation: %v", err)
	}
	brokenTransition := transition
	brokenTransition.seal = zeroDigestV2
	if _, err = brokenTransition.CanonicalCopyV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("broken transition: %v", err)
	}
	brokenTombstone := tombstone
	brokenTombstone.seal = zeroDigestV2
	if _, err = brokenTombstone.CanonicalCopyV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("broken tombstone: %v", err)
	}
}

func TestFailureClassificationAndInputBranchesV2(t *testing.T) {
	for name, test := range map[string]struct {
		err  error
		kind OutcomeKindV2
		fail FailureClass
	}{
		"rollback-conflict": {err: errRollbackConflictV2, kind: OutcomeConflictV2},
		"cas-conflict":      {err: ErrStateCASConflict, kind: OutcomeConflictV2},
		"pre-unavailable":   {err: ErrPreCommitUnavailable, kind: OutcomeUnavailableV2},
		"commit-unknown":    {err: ErrCommitUnknown, kind: OutcomeUnavailableV2},
		"store-invariant":   {err: ErrStoreInvariant, fail: FailureInvariant},
		"typed":             {err: fail(FailureCanonical), fail: FailureCanonical},
		"unknown":           {err: errors.New("unknown"), fail: FailureInternal},
	} {
		t.Run(name, func(t *testing.T) {
			outcome, err := classifyStoreOutcomeV2(test.err)
			if test.kind != "" {
				if err != nil || outcome.KindV2() != test.kind {
					t.Fatalf("kind=%s err=%v", outcome.KindV2(), err)
				}
			} else if ClassOf(err) != test.fail {
				t.Fatalf("failure=%s err=%v", ClassOf(err), err)
			}
		})
	}
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	if _, err := engine.Execute(context.Background(), fixture.call, []byte("{}"), nil); ClassOf(err) != FailureCanonical {
		t.Fatalf("invalid request: %v", err)
	}
	if _, err := engine.Resolve(context.Background(), fixture.call, []byte("{}")); ClassOf(err) != FailureCanonical {
		t.Fatalf("invalid query: %v", err)
	}
	var nilEngine *EngineV2
	if _, err := nilEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw, nil); ClassOf(err) != FailureInternal {
		t.Fatalf("nil execute: %v", err)
	}
	if _, err := nilEngine.Resolve(context.Background(), fixture.call, []byte("{}")); ClassOf(err) != FailureInternal {
		t.Fatalf("nil resolve: %v", err)
	}

	valid := ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.prepareRequestRaw, CanonicalResponseRaw: fixture.prepareResponseRaw,
		SignedReceiptRaw: fixture.prepareReceiptRaw, ArtifactRaw: fixture.prepareRaw, BeforeCheckpointRaw: fixture.currentRaw,
	}
	bad := valid
	bad.CanonicalRequestRaw = []byte("{}")
	if _, err := NewResultMaterialV2(bad); ClassOf(err) != FailureCanonical {
		t.Fatalf("bad material request: %v", err)
	}
	bad = valid
	bad.CanonicalResponseRaw = []byte("{}")
	if _, err := NewResultMaterialV2(bad); ClassOf(err) != FailureBinding {
		t.Fatalf("bad material response: %v", err)
	}
	bad = valid
	bad.SignedReceiptRaw = []byte("{}")
	if _, err := NewResultMaterialV2(bad); ClassOf(err) != FailureCanonical {
		t.Fatalf("bad material receipt: %v", err)
	}
	bad = valid
	bad.BeforeCheckpointRaw = []byte("wrong")
	if _, err := NewResultMaterialV2(bad); ClassOf(err) != FailureBinding {
		t.Fatalf("bad material checkpoint: %v", err)
	}
	bad = valid
	bad.BeforePrepareRaw = fixture.prepareRaw
	if _, err := NewResultMaterialV2(bad); ClassOf(err) != FailureBinding {
		t.Fatalf("prepare with input Prepare: %v", err)
	}
	finalBad := ResultMaterialFieldsV2{
		CanonicalRequestRaw: fixture.finalRequestRaw, CanonicalResponseRaw: fixture.finalResponseRaw,
		SignedReceiptRaw: fixture.finalReceiptRaw, ArtifactRaw: fixture.nextRaw, BeforeCheckpointRaw: fixture.currentRaw,
	}
	if _, err := NewResultMaterialV2(finalBad); ClassOf(err) != FailureBinding {
		t.Fatalf("finalize without Prepare: %v", err)
	}

	checkpointDigest := ordinarySHA256V2(fixture.currentRaw)
	if _, err := NewStateV2(StateFieldsV2{
		StateNamespace: "floor.primary", Sequence: 1, CurrentCheckpointSHA256: checkpointDigest,
		PendingPrepareSHA256: ordinarySHA256V2([]byte("prepare")), PendingStateSHA256: zeroDigestV2,
		PendingTransitionOperation: "commit-bundle",
	}); ClassOf(err) != FailureCanonical {
		t.Fatalf("partial pending state accepted: %v", err)
	}
	if validTransitionOperationV2("delete") {
		t.Fatal("unknown transition operation accepted")
	}
	if _, err := NewStateV2(StateFieldsV2{
		StateNamespace: "floor.primary", Sequence: uint64(math.MaxInt64),
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: zeroDigestV2,
		PendingStateSHA256: zeroDigestV2,
	}); err != nil {
		t.Fatalf("MaxInt64 state boundary rejected: %v", err)
	}
	if _, err := NewStateV2(StateFieldsV2{
		StateNamespace: "floor.primary", Sequence: uint64(math.MaxInt64) + 1,
		CurrentCheckpointSHA256: checkpointDigest, PendingPrepareSHA256: zeroDigestV2,
		PendingStateSHA256: zeroDigestV2,
	}); ClassOf(err) != FailureCanonical {
		t.Fatalf("uint64 state not interoperable with signed bigint: %v", err)
	}
	maxPolicy := policyFieldsV2(fixture)
	maxPolicy.CurrentAuthorizationGeneration = uint64(math.MaxInt64)
	maxPolicy.MinimumAnchorTrustSequence = uint64(math.MaxInt64)
	maxPolicy.MinimumStateSequence = uint64(math.MaxInt64)
	if _, err := NewProtectedVerificationV2(maxPolicy); err != nil {
		t.Fatalf("MaxInt64 protected counters rejected: %v", err)
	}
	for name, mutate := range map[string]func(*ProtectedVerificationFieldsV2){
		"authorization-generation": func(value *ProtectedVerificationFieldsV2) {
			value.CurrentAuthorizationGeneration = uint64(math.MaxInt64) + 1
		},
		"trust-floor": func(value *ProtectedVerificationFieldsV2) {
			value.MinimumAnchorTrustSequence = uint64(math.MaxInt64) + 1
		},
		"state-floor": func(value *ProtectedVerificationFieldsV2) {
			value.MinimumStateSequence = uint64(math.MaxInt64) + 1
		},
	} {
		overflowPolicy := policyFieldsV2(fixture)
		mutate(&overflowPolicy)
		if _, err := NewProtectedVerificationV2(overflowPolicy); ClassOf(err) != FailureCanonical {
			t.Fatalf("%s uint64 policy counter not interoperable with signed bigint: %v", name, err)
		}
	}
}

func TestReplayRechecksCurrentAuthorizationGenerationV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		}); err != nil {
		t.Fatal(err)
	}
	query, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	rolledBack := policyFieldsV2(fixture)
	rolledBack.CurrentAuthorizationGeneration = 2
	rolledBackPolicy := mustPolicyV2(t, rolledBack)
	store.policy = rolledBackPolicy
	if _, err := engine.Resolve(context.Background(), fixture.call, query); ClassOf(err) != FailureBinding {
		t.Fatalf("authorization generation rollback accepted: %v", err)
	}
	advanced := policyFieldsV2(fixture)
	advanced.CurrentAuthorizationGeneration = 4
	advancedPolicy := mustPolicyV2(t, advanced)
	store.policy = advancedPolicy
	result, err := engine.Resolve(context.Background(), fixture.call, query)
	if err != nil || result.KindV2() != OutcomeReplayV2 {
		t.Fatalf("currently authorized advanced generation replay: kind=%s err=%v", result.KindV2(), err)
	}
}

func TestCommitUnknownResolvesExactWithoutResigningV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	store.commitUnknownAfterPublish = true
	engine, _ := NewEngineV2(store)
	var factories atomic.Int64
	unknown, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			factories.Add(1)
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil || unknown.KindV2() != OutcomeUnavailableV2 || store.publishCount != 1 || factories.Load() != 1 {
		t.Fatalf("unknown commit: kind=%s publishes=%d factories=%d err=%v", unknown.KindV2(), store.publishCount, factories.Load(), err)
	}
	query, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	resolved, err := engine.Resolve(context.Background(), fixture.call, query)
	if err != nil || resolved.KindV2() != OutcomeReplayV2 {
		t.Fatalf("resolve after lost commit ACK: kind=%s err=%v", resolved.KindV2(), err)
	}
	record, _ := resolved.RecordV2()
	response, _ := record.ResponseCopyV2()
	if !bytes.Equal(response, fixture.prepareResponseRaw) {
		t.Fatal("unknown-commit resolve did not return original exact response")
	}
	replayed, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error) {
			factories.Add(1)
			return ResultMaterialV2{}, errors.New("must not sign again")
		})
	if err != nil || replayed.KindV2() != OutcomeReplayV2 || factories.Load() != 1 || store.publishCount != 1 {
		t.Fatalf("resubmission regenerated result: kind=%s factories=%d publishes=%d err=%v", replayed.KindV2(), factories.Load(), store.publishCount, err)
	}
}

func TestPolicyAndTrustAreLoadedInsideCommitBarrierV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	// An old pre-transaction policy snapshot exists in fixture.policy, but the
	// Engine API cannot accept it. Updating the authoritative policy before the
	// transaction makes the old generation receipt fail closed.
	advancedGeneration := policyFieldsV2(fixture)
	advancedGeneration.CurrentAuthorizationGeneration = 4
	store.policy = mustPolicyV2(t, advancedGeneration)
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		}); ClassOf(err) != FailureVerification {
		t.Fatalf("stale authorization snapshot committed: %v", err)
	}
	if store.publishCount != 0 {
		t.Fatal("authorization update raced past transaction barrier")
	}
	advancedTrust := policyFieldsV2(fixture)
	advancedTrust.MinimumAnchorTrustSequence = 8
	store.policy = mustPolicyV2(t, advancedTrust)
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		}); ClassOf(err) != FailureVerification {
		t.Fatalf("stale trust floor snapshot committed: %v", err)
	}
	if store.publishCount != 0 {
		t.Fatal("trust-floor update raced past transaction barrier")
	}
}

func TestPolicyRevisionUpdatesShareCommitBarrierV2(t *testing.T) {
	for name, mutate := range map[string]func(*ProtectedVerificationFieldsV2){
		"authorization-generation": func(value *ProtectedVerificationFieldsV2) {
			value.CurrentAuthorizationGeneration = 4
		},
		"trust-floor": func(value *ProtectedVerificationFieldsV2) {
			value.MinimumAnchorTrustSequence = 8
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newLedgerFixtureV2(t)
			store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
			engine, _ := NewEngineV2(store)
			material := prepareMaterialV2(t, fixture)
			factoryEntered := make(chan struct{})
			factoryRelease := make(chan struct{})
			type executeResultV2 struct {
				outcome ResolveOutcomeV2
				err     error
			}
			executeDone := make(chan executeResultV2, 1)
			go func() {
				outcome, executeErr := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
					func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
						startedAt, signingErr := signing.StartedAtV2()
						if signingErr != nil || !startedAt.Equal(fixture.prepareCompletedAt) {
							return ResultMaterialV2{}, errors.New("invalid protected signing context")
						}
						close(factoryEntered)
						<-factoryRelease
						return material, nil
					})
				executeDone <- executeResultV2{outcome: outcome, err: executeErr}
			}()
			<-factoryEntered

			updatedFields := policyFieldsV2(fixture)
			mutate(&updatedFields)
			updatedPolicy := mustPolicyV2(t, updatedFields)
			updateAttempting := make(chan struct{})
			updateDone := make(chan struct{})
			go func() {
				store.replacePolicyV2(updatedPolicy, updateAttempting)
				close(updateDone)
			}()
			<-updateAttempting
			updateBypassedBarrier := false
			select {
			case <-updateDone:
				updateBypassedBarrier = true
			default:
			}

			close(factoryRelease)
			prepared := <-executeDone
			if updateBypassedBarrier {
				t.Fatal("policy update bypassed the active transaction barrier")
			}
			if prepared.err != nil || prepared.outcome.KindV2() != OutcomeAppliedV2 {
				t.Fatalf("serialized prepare: kind=%s err=%v", prepared.outcome.KindV2(), prepared.err)
			}
			<-updateDone

			store.protectedNow = fixture.finalCompletedAt
			if _, executeErr := engine.Execute(context.Background(), fixture.call, fixture.finalRequestRaw,
				func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
					assertSigningContextStartedAtV2(t, signing, fixture.finalCompletedAt)
					return finalizeMaterialV2(t, fixture), nil
				}); ClassOf(executeErr) != FailureVerification {
				t.Fatalf("old receipt admitted after committed policy update: %v", executeErr)
			}
			if store.publishCount != 1 {
				t.Fatalf("post-update old receipt published: count=%d", store.publishCount)
			}
		})
	}
}

func TestHistoricalReplayRequiresAncestorProofV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, fixture.prepareCompletedAt)
	engine, _ := NewEngineV2(store)
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.prepareCompletedAt)
			return prepareMaterialV2(t, fixture), nil
		}); err != nil {
		t.Fatal(err)
	}
	store.protectedNow = fixture.finalCompletedAt
	if _, err := engine.Execute(context.Background(), fixture.call, fixture.finalRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, fixture.finalCompletedAt)
			return finalizeMaterialV2(t, fixture), nil
		}); err != nil {
		t.Fatal(err)
	}
	currentDigest, _ := store.state.SHA256V2()
	delete(store.stateParents, currentDigest)
	query, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	if _, err := engine.Resolve(context.Background(), fixture.call, query); ClassOf(err) != FailureInvariant {
		t.Fatalf("forked/non-ancestor historical record replayed: %v", err)
	}
}

func TestProtectedClockExactBoundaryAndRollbackV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	completedAt := fixture.prepareCompletedAt
	exactStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	exactStore.clockValues = []time.Time{completedAt, completedAt}
	exactEngine, _ := NewEngineV2(exactStore)
	result, err := exactEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt)
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil || result.KindV2() != OutcomeAppliedV2 {
		t.Fatalf("start == receipt == end boundary: kind=%s err=%v", result.KindV2(), err)
	}

	crossStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	crossStore.clockValues = []time.Time{completedAt.Add(-time.Microsecond), completedAt}
	crossEngine, _ := NewEngineV2(crossStore)
	result, err = crossEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt.Add(-time.Microsecond))
			return prepareMaterialV2(t, fixture), nil
		})
	if err != nil || result.KindV2() != OutcomeAppliedV2 {
		t.Fatalf("factory crossing one microsecond: kind=%s err=%v", result.KindV2(), err)
	}

	for name, clocks := range map[string][]time.Time{
		"receipt-before-start": {completedAt.Add(time.Microsecond), completedAt.Add(2 * time.Microsecond)},
		"receipt-after-end":    {completedAt.Add(-2 * time.Microsecond), completedAt.Add(-time.Microsecond)},
	} {
		t.Run(name, func(t *testing.T) {
			store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
			store.clockValues = clocks
			engine, _ := NewEngineV2(store)
			if _, executeErr := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
				func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
					assertSigningContextStartedAtV2(t, signing, clocks[0])
					return prepareMaterialV2(t, fixture), nil
				}); ClassOf(executeErr) != FailureVerification {
				t.Fatalf("receipt outside protected interval accepted: %v", executeErr)
			}
			if store.publishCount != 0 {
				t.Fatal("out-of-window receipt was published")
			}
		})
	}

	rollbackStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	rollbackStore.clockValues = []time.Time{completedAt, completedAt.Add(-time.Microsecond)}
	rollbackEngine, _ := NewEngineV2(rollbackStore)
	if _, err = rollbackEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt)
			return prepareMaterialV2(t, fixture), nil
		}); ClassOf(err) != FailureInvariant {
		t.Fatalf("second protected clock read rolled back without invariant failure: %v", err)
	}
	if rollbackStore.publishCount != 0 {
		t.Fatal("clock rollback committed a result")
	}

	for name, errorIndex := range map[string]int{"start-read": 0, "completion-read": 1} {
		t.Run(name+"-error", func(t *testing.T) {
			store := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
			store.clockValues = []time.Time{completedAt, completedAt}
			store.clockErrors[errorIndex] = ErrPreCommitUnavailable
			engine, _ := NewEngineV2(store)
			factoryCalls := 0
			outcome, executeErr := engine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
				func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
					factoryCalls++
					assertSigningContextStartedAtV2(t, signing, completedAt)
					return prepareMaterialV2(t, fixture), nil
				})
			if executeErr != nil || outcome.KindV2() != OutcomeUnavailableV2 || store.publishCount != 0 {
				t.Fatalf("protected clock error: kind=%s publish=%d err=%v", outcome.KindV2(), store.publishCount, executeErr)
			}
			wantFactoryCalls := 0
			if errorIndex == 1 {
				wantFactoryCalls = 1
			}
			if factoryCalls != wantFactoryCalls {
				t.Fatalf("factory calls=%d want=%d", factoryCalls, wantFactoryCalls)
			}
		})
	}

	maxStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	maxStore.clockValues = []time.Time{completedAt, completedAt.Add(MaximumFactoryDurationV2)}
	maxEngine, _ := NewEngineV2(maxStore)
	if outcome, executeErr := maxEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt)
			return prepareMaterialV2(t, fixture), nil
		}); executeErr != nil || outcome.KindV2() != OutcomeAppliedV2 {
		t.Fatalf("maximum factory duration boundary rejected: kind=%s err=%v", outcome.KindV2(), executeErr)
	}
	overStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	overStore.clockValues = []time.Time{completedAt, completedAt.Add(MaximumFactoryDurationV2 + time.Microsecond)}
	overEngine, _ := NewEngineV2(overStore)
	if _, executeErr := overEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt)
			return prepareMaterialV2(t, fixture), nil
		}); ClassOf(executeErr) != FailureVerification || overStore.publishCount != 0 {
		t.Fatalf("overlong factory admitted: publishes=%d err=%v", overStore.publishCount, executeErr)
	}

	// The receipt is honestly completed while the retained Prepare is active,
	// but the factory returns after its expiry. The post-factory admission pass
	// must reject it even though the receipt is inside the protected interval
	// and the duration remains below MaximumFactoryDurationV2.
	expiryStart := fixture.now.Add(29 * time.Second)
	expiryEnd := fixture.now.Add(31 * time.Second)
	expiryStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, expiryStart)
	expiryStore.clockValues = []time.Time{expiryStart, expiryEnd}
	expiryEngine, _ := NewEngineV2(expiryStore)
	if _, executeErr := expiryEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, expiryStart)
			return prepareMaterialCompletedAtV2(t, fixture, expiryStart), nil
		}); ClassOf(executeErr) != FailureVerification || expiryStore.publishCount != 0 {
		t.Fatalf("factory crossing Prepare expiry admitted: publishes=%d err=%v", expiryStore.publishCount, executeErr)
	}

	contextValue, err := makeSigningContextV2(completedAt)
	if err != nil {
		t.Fatal(err)
	}
	assertSigningContextStartedAtV2(t, contextValue, completedAt)
	returned, _ := contextValue.StartedAtV2()
	returned = returned.Add(time.Hour)
	if returned.Equal(completedAt) {
		t.Fatal("local time value did not change during read-only snapshot test")
	}
	assertSigningContextStartedAtV2(t, contextValue, completedAt)
	tampered := contextValue
	tampered.binding = &signingContextBindingV2{startedAt: completedAt.Add(time.Microsecond), seal: contextValue.binding.seal}
	if _, err = tampered.StartedAtV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("tampered signing context accepted: %v", err)
	}
	if _, err = (SigningContextV2{}).StartedAtV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero signing context accepted: %v", err)
	}

	replayStore := newDeterministicStoreV2(fixture.prepareState, fixture.policy, completedAt)
	replayEngine, _ := NewEngineV2(replayStore)
	if _, executeErr := replayEngine.Execute(context.Background(), fixture.call, fixture.prepareRequestRaw,
		func(_ context.Context, _ StateV2, _ []byte, signing SigningContextV2) (ResultMaterialV2, error) {
			assertSigningContextStartedAtV2(t, signing, completedAt)
			return prepareMaterialV2(t, fixture), nil
		}); executeErr != nil {
		t.Fatal(executeErr)
	}
	query, _ := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(fixture.prepareRequestRaw)
	replayStore.protectedNow = completedAt
	if outcome, resolveErr := replayEngine.Resolve(context.Background(), fixture.call, query); resolveErr != nil || outcome.KindV2() != OutcomeReplayV2 {
		t.Fatalf("replay exact fresh-now boundary: kind=%s err=%v", outcome.KindV2(), resolveErr)
	}
	replayStore.protectedNow = completedAt.Add(-time.Microsecond)
	if _, resolveErr := replayEngine.Resolve(context.Background(), fixture.call, query); ClassOf(resolveErr) != FailureVerification {
		t.Fatalf("replay accepted receipt after fresh protected now: %v", resolveErr)
	}
	if _, err = NewAuthenticatedCallV2(AuthenticatedCallFieldsV2{}); ClassOf(err) != FailureCanonical {
		t.Fatalf("unauthenticated call accepted: %v", err)
	}
}

func assertSigningContextStartedAtV2(t *testing.T, value SigningContextV2, expected time.Time) {
	t.Helper()
	startedAt, err := value.StartedAtV2()
	if err != nil || !startedAt.Equal(expected.UTC().Truncate(time.Microsecond)) {
		t.Fatalf("signing context start=%s want=%s err=%v", startedAt, expected, err)
	}
}

func TestStateTransitionInvariantNegativesV2(t *testing.T) {
	fixture := newLedgerFixtureV2(t)
	before, _ := fixture.prepareState.FieldsV2()
	prepared, _ := fixture.preparedState.FieldsV2()
	finalized, _ := fixture.finalState.FieldsV2()
	prepareDigest := ordinarySHA256V2(fixture.prepareRaw)
	nextDigest := ordinarySHA256V2(fixture.nextRaw)
	if err := validateStateTransitionV2(finalityanchorexactresultv2.OperationPrepare, "commit-bundle", before, prepared, prepareDigest); err != nil {
		t.Fatal(err)
	}
	wrongNamespace := prepared
	wrongNamespace.StateNamespace = "floor.other"
	if validateStateTransitionV2(finalityanchorexactresultv2.OperationPrepare, "commit-bundle", before, wrongNamespace, prepareDigest) == nil {
		t.Fatal("cross-namespace transition accepted")
	}
	badBefore := before
	badBefore.PendingPrepareSHA256 = prepareDigest
	if validateStateTransitionV2(finalityanchorexactresultv2.OperationPrepare, "commit-bundle", badBefore, prepared, prepareDigest) == nil {
		t.Fatal("prepare over pending state accepted")
	}
	if err := validateStateTransitionV2(finalityanchorexactresultv2.OperationFinalize, "commit-bundle", prepared, finalized, nextDigest); err != nil {
		t.Fatal(err)
	}
	badFinal := finalized
	badFinal.PendingStateSHA256 = ordinarySHA256V2([]byte("unexpected"))
	if validateStateTransitionV2(finalityanchorexactresultv2.OperationFinalize, "commit-bundle", prepared, badFinal, nextDigest) == nil {
		t.Fatal("finalize retaining pending state accepted")
	}
	if validateStateTransitionV2("delete", "commit-bundle", before, prepared, prepareDigest) == nil {
		t.Fatal("unknown mutation transition accepted")
	}
	if _, err := (StateV2{}).FieldsV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero state accessor: %v", err)
	}
	if _, err := (KeyV2{}).FieldsV2(); ClassOf(err) != FailureInternal {
		t.Fatalf("zero key accessor: %v", err)
	}
}

func mustStateRawV2(t *testing.T, state StateV2) []byte {
	t.Helper()
	raw, err := state.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
