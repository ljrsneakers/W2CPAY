package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type memoryConsumptionStoreV2 struct {
	mu sync.Mutex

	slot                  ConsumptionFenceSlotV2
	stored                finalityanchorwitnessadmissionv2.StoredConsumptionV2
	fenceErr              error
	storedErr             error
	consumeErr            error
	consumeResultOverride *ConsumedFenceV2
	outerErr              error
	commitOnError         bool

	transactionCalls int
	callbackCalls    int
	fenceLoads       int
	storedLoads      int
	consumeCalls     int
	order            []string
}

type memoryConsumptionTxV2 struct {
	store   *memoryConsumptionStoreV2
	pending *ConsumedFenceV2
}

func (store *memoryConsumptionStoreV2) WithLinearizableFenceConsumption(
	ctx context.Context,
	_ ConsumptionExpectationV2,
	fn func(ConsumptionTransactionV2) error,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.transactionCalls++
	if ctx == nil || fn == nil {
		return ErrStoreInvariantV2
	}
	store.callbackCalls++
	tx := &memoryConsumptionTxV2{store: store}
	if err := fn(tx); err != nil {
		return err
	}
	if store.outerErr != nil {
		if store.commitOnError {
			tx.commitV2()
		}
		return store.outerErr
	}
	tx.commitV2()
	return nil
}

func (tx *memoryConsumptionTxV2) LoadFenceForConsumptionForUpdate(
	context.Context,
	ConsumptionExpectationV2,
) (ConsumptionFenceSlotV2, error) {
	tx.store.fenceLoads++
	tx.store.order = append(tx.store.order, "fence")
	if tx.store.fenceErr != nil {
		return ConsumptionFenceSlotV2{}, tx.store.fenceErr
	}
	return tx.store.slot, nil
}

func (tx *memoryConsumptionTxV2) LoadExactStoredConsumptionForUpdate(
	context.Context,
	ConsumptionExpectationV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	tx.store.storedLoads++
	tx.store.order = append(tx.store.order, "stored")
	if tx.store.storedErr != nil {
		return finalityanchorwitnessadmissionv2.StoredConsumptionV2{}, tx.store.storedErr
	}
	return tx.store.stored, nil
}

func (tx *memoryConsumptionTxV2) ConsumeArmedFence(
	_ context.Context,
	armed ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumedFenceV2, error) {
	tx.store.consumeCalls++
	tx.store.order = append(tx.store.order, "consume")
	if tx.store.consumeErr != nil {
		return ConsumedFenceV2{}, tx.store.consumeErr
	}
	consumed, err := NewConsumedFenceV2(armed, stored)
	if err != nil {
		return ConsumedFenceV2{}, err
	}
	tx.pending = &consumed
	if tx.store.consumeResultOverride != nil {
		return *tx.store.consumeResultOverride, nil
	}
	return consumed, nil
}

func (tx *memoryConsumptionTxV2) commitV2() {
	if tx.pending == nil {
		return
	}
	slot, err := NewConsumedConsumptionFenceSlotV2(*tx.pending)
	if err != nil {
		panic(err)
	}
	tx.store.slot = slot
}

func consumptionStoreFixtureV2(
	t *testing.T,
	suffix string,
) (*memoryConsumptionStoreV2, finalityanchorwitnessadmissionv2.StoredConsumptionV2) {
	t.Helper()
	selector, stored := storedConsumptionFixtureV2(t, suffix)
	armStore := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, armStore)
	result := engine.Arm(context.Background(), mustFenceSpecFromSelectorFixtureV2(t, selector))
	if armStatusFixtureV2(t, result) != ArmKnownNewPermitV2 {
		t.Fatal("fixture did not arm a new fence")
	}
	armed, err := result.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := NewArmedConsumptionFenceSlotV2(armed)
	if err != nil {
		t.Fatal(err)
	}
	return &memoryConsumptionStoreV2{slot: slot, stored: stored}, stored
}

func mustFenceSpecFromSelectorFixtureV2(
	t *testing.T,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
) FenceSpecV2 {
	t.Helper()
	spec, err := NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestConsumptionResolverArmedToConsumedAndExactTerminalIdempotencyV2(t *testing.T) {
	store, stored := consumptionStoreFixtureV2(t, "resolver-success")
	storedFields, err := stored.FieldsV2()
	if err != nil || storedFields.DurableIntentSHA256 == storedFields.IntentSHA256 {
		t.Fatalf("base durable digest was not independently sealed: fields=%+v err=%v", storedFields, err)
	}
	resolver, err := NewConsumptionResolverV2(store)
	if err != nil {
		t.Fatal(err)
	}
	first := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, first); status != ConsumptionKnownNewV2 {
		t.Fatalf("first status=%s", status)
	}
	consumed, err := first.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	if phase, phaseErr := consumed.PhaseV2(); phaseErr != nil || phase != FencePhaseConsumedV2 {
		t.Fatalf("phase=%q err=%v", phase, phaseErr)
	}
	second := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, second); status != ConsumptionExistingExactV2 {
		t.Fatalf("second status=%s", status)
	}
	secondConsumed, err := second.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, _ := consumed.CanonicalCopyV2()
	secondRaw, _ := secondConsumed.CanonicalCopyV2()
	if !bytes.Equal(firstRaw, secondRaw) || store.consumeCalls != 1 ||
		store.fenceLoads != 2 || store.storedLoads != 2 ||
		strings.Join(store.order, ",") != "stored,fence,consume,stored,fence" {
		t.Fatalf("consume=%d fence=%d stored=%d order=%v", store.consumeCalls, store.fenceLoads, store.storedLoads, store.order)
	}
}

func TestConsumptionResolverBindsBothIndependentIntentDigestsV2(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2)
	}{
		{
			name: "base durable intent digest",
			mutate: func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
				fields.DurableIntentSHA256 = digestFixtureV2([]byte("different-base-durable-intent"))
			},
		},
		{
			name: "locked consumption intent seal",
			mutate: func(fields *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
				fields.IntentSHA256 = digestFixtureV2([]byte("different-locked-consumption-intent"))
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, authoritative := consumptionStoreFixtureV2(t, "digest-bind-"+strings.ReplaceAll(test.name, " ", "-"))
			caller := rebuildStoredConsumptionFixtureV2(t, authoritative, test.mutate)
			resolver, _ := NewConsumptionResolverV2(store)
			result := resolver.ResolveConsumption(context.Background(), caller)
			if status := consumptionStatusFixtureV2(t, result); status != ConsumptionConflictManualV2 ||
				store.consumeCalls != 0 {
				t.Fatalf("status=%s consume=%d", status, store.consumeCalls)
			}
		})
	}
}

func TestConsumptionResolverUnknownCommitNeverClaimsTerminalV2(t *testing.T) {
	store, stored := consumptionStoreFixtureV2(t, "resolver-unknown")
	store.outerErr = errors.Join(errors.New("lost acknowledgement"), ErrCommitUnknownV2)
	store.commitOnError = true
	resolver, _ := NewConsumptionResolverV2(store)
	unknown := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, unknown); status != ConsumptionUnknownV2 {
		t.Fatalf("unknown status=%s", status)
	}
	if _, err := unknown.ConsumedFenceV2(); err == nil {
		t.Fatal("unknown result exposed a terminal fence")
	}
	store.outerErr = nil
	recovered := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, recovered); status != ConsumptionExistingExactV2 {
		t.Fatalf("recovered status=%s", status)
	}
}

func TestConsumptionResolverRejectsMismatchedExistingTerminalV2(t *testing.T) {
	for _, field := range []string{"record", "outcome"} {
		t.Run(field, func(t *testing.T) {
			store, stored := consumptionStoreFixtureV2(t, "terminal-mismatch-"+field)
			_, armed, _, err := store.slot.snapshotV2()
			if err != nil {
				t.Fatal(err)
			}
			consumed, err := NewConsumedFenceV2(armed, stored)
			if err != nil {
				t.Fatal(err)
			}
			document := consumed.binding.document
			if field == "record" {
				document.RecordSHA256 = digestFixtureV2([]byte("different-terminal-record"))
			} else {
				document.StoredConsumptionOutcomeSHA256 = digestFixtureV2([]byte("different-terminal-outcome"))
			}
			mismatched, err := consumedFenceFromDocumentV2(armed, document)
			if err != nil {
				t.Fatal(err)
			}
			store.slot, err = NewConsumedConsumptionFenceSlotV2(mismatched)
			if err != nil {
				t.Fatal(err)
			}
			resolver, _ := NewConsumptionResolverV2(store)
			result := resolver.ResolveConsumption(context.Background(), stored)
			if status := consumptionStatusFixtureV2(t, result); status != ConsumptionConflictManualV2 ||
				store.consumeCalls != 0 {
				t.Fatalf("status=%s consume=%d", status, store.consumeCalls)
			}
		})
	}
}

func TestConsumptionResolverRejectsNoncandidateConsumeResultWithRollbackV2(t *testing.T) {
	store, stored := consumptionStoreFixtureV2(t, "consume-noncandidate")
	_, armed, _, err := store.slot.snapshotV2()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	document := candidate.binding.document
	document.RecordSHA256 = digestFixtureV2([]byte("noncandidate-record"))
	noncandidate, err := consumedFenceFromDocumentV2(armed, document)
	if err != nil {
		t.Fatal(err)
	}
	store.consumeResultOverride = &noncandidate
	resolver, _ := NewConsumptionResolverV2(store)
	result := resolver.ResolveConsumption(context.Background(), stored)
	kind, _, _, slotErr := store.slot.snapshotV2()
	if status := consumptionStatusFixtureV2(t, result); status != ConsumptionConflictManualV2 ||
		store.consumeCalls != 1 || slotErr != nil || kind != ConsumptionFenceArmedV2 {
		t.Fatalf("status=%s consume=%d kind=%s slotErr=%v", status, store.consumeCalls, kind, slotErr)
	}
}

func TestConsumptionResolverStoredLoaderFailureStopsBeforeFenceV2(t *testing.T) {
	store, stored := consumptionStoreFixtureV2(t, "stored-loader-error")
	store.storedErr = ErrPreCommitUnavailableV2
	resolver, _ := NewConsumptionResolverV2(store)
	result := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, result); status != ConsumptionUnavailableV2 ||
		store.storedLoads != 1 || store.fenceLoads != 0 || store.consumeCalls != 0 {
		t.Fatalf("status=%s stored=%d fence=%d consume=%d", status, store.storedLoads, store.fenceLoads, store.consumeCalls)
	}
}

func TestConsumptionResolverRejectsCallerStoreMismatchAndNegativePathsV2(t *testing.T) {
	store, _ := consumptionStoreFixtureV2(t, "resolver-mismatch")
	_, other := storedConsumptionFixtureV2(t, "resolver-other")
	resolver, _ := NewConsumptionResolverV2(store)
	if status := consumptionStatusFixtureV2(t, resolver.ResolveConsumption(context.Background(), other)); status != ConsumptionConflictManualV2 {
		t.Fatalf("mismatch status=%s", status)
	}
	if store.consumeCalls != 0 {
		t.Fatal("mismatch advanced the fence")
	}

	for _, test := range []struct {
		name string
		err  error
		want ConsumptionStatusV2
	}{
		{name: "missing is conflict", err: ErrFenceConflictV2, want: ConsumptionConflictManualV2},
		{name: "unavailable", err: ErrPreCommitUnavailableV2, want: ConsumptionUnavailableV2},
		{name: "unknown", err: ErrCommitUnknownV2, want: ConsumptionUnknownV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, stored := consumptionStoreFixtureV2(t, "negative-"+strings.ReplaceAll(test.name, " ", "-"))
			candidate.fenceErr = test.err
			resolver, _ := NewConsumptionResolverV2(candidate)
			result := resolver.ResolveConsumption(context.Background(), stored)
			if status := consumptionStatusFixtureV2(t, result); status != test.want ||
				candidate.storedLoads != 1 || candidate.consumeCalls != 0 {
				t.Fatalf("status=%s stored=%d consume=%d", status, candidate.storedLoads, candidate.consumeCalls)
			}
		})
	}
}

func TestConsumptionResolverCanceledAndConstructorValidationV2(t *testing.T) {
	if _, err := NewConsumptionResolverV2(nil); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil store=%v", err)
	}
	store, stored := consumptionStoreFixtureV2(t, "resolver-canceled")
	resolver, _ := NewConsumptionResolverV2(store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if status := consumptionStatusFixtureV2(t, resolver.ResolveConsumption(ctx, stored)); status != ConsumptionUnavailableV2 || store.transactionCalls != 0 {
		t.Fatalf("status=%s transactions=%d", status, store.transactionCalls)
	}
}

func consumptionStatusFixtureV2(t *testing.T, result ConsumptionResultV2) ConsumptionStatusV2 {
	t.Helper()
	status, err := result.StatusV2()
	if err != nil {
		t.Fatal(err)
	}
	return status
}

var _ TransactionalConsumptionStoreV2 = (*memoryConsumptionStoreV2)(nil)
var _ ConsumptionTransactionV2 = (*memoryConsumptionTxV2)(nil)
