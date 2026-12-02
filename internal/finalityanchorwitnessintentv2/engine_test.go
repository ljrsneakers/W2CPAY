package finalityanchorwitnessintentv2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKnownNewThenExistingNeverReissuesPermitV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.known-new", "effect-known-new", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.known-new", "request.known-new",
	)
	store := newMemoryIntentStoreV2(fixture.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}

	first := creator.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, first, CreationKnownNewDispatchPermitV2)
	intent, err := first.IntentV2()
	if err != nil {
		t.Fatal(err)
	}
	fields, err := intent.FieldsV2()
	if err != nil || fields.Phase != IntentPhaseResolveOnlyV2 || fields.IntentID != fixture.intentID ||
		fields.EffectID != fixture.effectID || fields.PrincipalID != fixture.principal ||
		fields.WitnessPolicyRevision != 19 {
		t.Fatalf("unexpected durable fields: %+v err=%v", fields, err)
	}
	manifestDigest, err := fixture.manifest.SHA256V2()
	if err != nil || fields.WitnessEndpointManifestSHA256 != manifestDigest {
		t.Fatalf("manifest digest=%q expected=%q err=%v", fields.WitnessEndpointManifestSHA256, manifestDigest, err)
	}
	permit, err := first.DispatchPermitV2()
	if err != nil || permit.ConsumeV2() != nil {
		t.Fatalf("first permit err=%v", err)
	}

	second := creator.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, second, CreationExistingResolveOnlyV2)
	requireNoPermitFixtureV2(t, second)
	restarted, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	third := restarted.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, third, CreationExistingResolveOnlyV2)
	requireNoPermitFixtureV2(t, third)

	transactions, loads, inserts, rows := store.snapshotCountsV2()
	if transactions != 3 || loads != 3 || inserts != 3 || rows != 1 {
		t.Fatalf("transactions=%d loads=%d inserts=%d rows=%d", transactions, loads, inserts, rows)
	}
}

func TestConcurrentHundredCreateAndCopiedPermitRaceV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.concurrent", "effect-concurrent", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.concurrent", "request.concurrent",
	)
	store := newMemoryIntentStoreV2(fixture.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 100
	results := make(chan CreationResultV2, workers)
	var createWG sync.WaitGroup
	for index := 0; index < workers; index++ {
		createWG.Add(1)
		go func() {
			defer createWG.Done()
			results <- creator.Create(context.Background(), fixture.spec)
		}()
	}
	createWG.Wait()
	close(results)

	knownNew, existing := 0, 0
	var permit DispatchPermitV2
	for result := range results {
		status, statusErr := result.StatusV2()
		if statusErr != nil {
			t.Fatal(statusErr)
		}
		switch status {
		case CreationKnownNewDispatchPermitV2:
			knownNew++
			permit, err = result.DispatchPermitV2()
			if err != nil {
				t.Fatal(err)
			}
		case CreationExistingResolveOnlyV2:
			existing++
			requireNoPermitFixtureV2(t, result)
		default:
			t.Fatalf("unexpected creation status %q", status)
		}
	}
	if knownNew != 1 || existing != workers-1 {
		t.Fatalf("known-new=%d existing=%d", knownNew, existing)
	}

	var successfulConsumes atomic.Int32
	var spentConsumes atomic.Int32
	var consumeWG sync.WaitGroup
	for index := 0; index < workers; index++ {
		permitCopy := permit
		consumeWG.Add(1)
		go func(value DispatchPermitV2) {
			defer consumeWG.Done()
			switch consumeErr := value.ConsumeV2(); {
			case consumeErr == nil:
				successfulConsumes.Add(1)
			case errors.Is(consumeErr, ErrPermitSpentV2):
				spentConsumes.Add(1)
			default:
				t.Errorf("unexpected consume error: %v", consumeErr)
			}
		}(permitCopy)
	}
	consumeWG.Wait()
	if successfulConsumes.Load() != 1 || spentConsumes.Load() != workers-1 {
		t.Fatalf("successful=%d spent=%d", successfulConsumes.Load(), spentConsumes.Load())
	}
	transactions, _, _, rows := store.snapshotCountsV2()
	if transactions != workers || rows != 1 {
		t.Fatalf("transactions=%d rows=%d", transactions, rows)
	}
}

func TestExactUniquenessConflictsFailClosedV2(t *testing.T) {
	original := newIntentFixtureV2(
		t, "intent.original", "global-effect", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.shared", "request.original",
	)
	store := newMemoryIntentStoreV2(original.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	requireStatusFixtureV2(t, creator.Create(context.Background(), original.spec), CreationKnownNewDispatchPermitV2)

	tests := []struct {
		name    string
		fixture intentFixtureV2
	}{
		{
			name: "same intent and effect different canonical body",
			fixture: newIntentFixtureV2(
				t, "intent.original", "global-effect", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.shared", "request.changed",
			),
		},
		{
			name: "same principal idempotency different effect",
			fixture: newIntentFixtureV2(
				t, "intent.other", "other-effect", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.shared", "request.other",
			),
		},
		{
			name: "global effect remains unique across principal rotation",
			fixture: newIntentFixtureV2(
				t, "intent.rotated", "global-effect", "principal.rotated", "binding-rotated",
				"namespace.alpha", "idem.rotated", "request.rotated",
			),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store.replaceAuthorityV2(test.fixture.authority)
			result := creator.Create(context.Background(), test.fixture.spec)
			requireStatusFixtureV2(t, result, CreationConflictManualV2)
			requireNoPermitFixtureV2(t, result)
		})
	}
	_, _, _, rows := store.snapshotCountsV2()
	if rows != 1 {
		t.Fatalf("rows=%d", rows)
	}
}

func TestCommitUnknownRecoveryNeverReissuesCommittedPermitV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.unknown", "effect-unknown", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.unknown", "request.unknown",
	)

	t.Run("unknown committed becomes exact existing", func(t *testing.T) {
		store := newMemoryIntentStoreV2(fixture.authority)
		creator, err := NewCreatorV2(store)
		if err != nil {
			t.Fatal(err)
		}
		store.configureUnknownV2(true, ErrCommitUnknownV2)
		unknown := creator.Create(context.Background(), fixture.spec)
		requireStatusFixtureV2(t, unknown, CreationUnknownV2)
		requireNoPermitFixtureV2(t, unknown)
		if _, err := unknown.IntentV2(); !errors.Is(err, ErrStoreInvariantV2) {
			t.Fatalf("unknown exposed intent: %v", err)
		}
		retry := creator.Create(context.Background(), fixture.spec)
		requireStatusFixtureV2(t, retry, CreationExistingResolveOnlyV2)
		requireNoPermitFixtureV2(t, retry)
	})

	t.Run("unknown rolled back permits only known exact reinsert", func(t *testing.T) {
		store := newMemoryIntentStoreV2(fixture.authority)
		creator, err := NewCreatorV2(store)
		if err != nil {
			t.Fatal(err)
		}
		store.configureUnknownV2(false, ErrCommitUnknownV2)
		unknown := creator.Create(context.Background(), fixture.spec)
		requireStatusFixtureV2(t, unknown, CreationUnknownV2)
		requireNoPermitFixtureV2(t, unknown)
		retry := creator.Create(context.Background(), fixture.spec)
		requireStatusFixtureV2(t, retry, CreationKnownNewDispatchPermitV2)
		if _, err := retry.DispatchPermitV2(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("commit unknown has priority over joined conflict", func(t *testing.T) {
		store := newMemoryIntentStoreV2(fixture.authority)
		creator, err := NewCreatorV2(store)
		if err != nil {
			t.Fatal(err)
		}
		store.configureUnknownV2(true, errors.Join(ErrIntentConflictV2, ErrCommitUnknownV2))
		result := creator.Create(context.Background(), fixture.spec)
		requireStatusFixtureV2(t, result, CreationUnknownV2)
		requireNoPermitFixtureV2(t, result)
		requireStatusFixtureV2(t, creator.Create(context.Background(), fixture.spec), CreationExistingResolveOnlyV2)
	})
}

func TestExistingRequiresExactEffectAndRequestAssociationsV2(t *testing.T) {
	for _, corrupt := range []string{"missing effect association", "missing request association", "wrong association owner"} {
		t.Run(corrupt, func(t *testing.T) {
			fixture := newIntentFixtureV2(
				t, "intent.associations", "effect-associations", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.associations", "request.associations",
			)
			store := newMemoryIntentStoreV2(fixture.authority)
			creator, err := NewCreatorV2(store)
			if err != nil {
				t.Fatal(err)
			}
			requireStatusFixtureV2(t, creator.Create(context.Background(), fixture.spec), CreationKnownNewDispatchPermitV2)
			store.mu.Lock()
			switch corrupt {
			case "missing effect association":
				delete(store.effects, fixture.effectID)
			case "missing request association":
				delete(store.requests, fixture.principal+"\x00idem.associations")
			case "wrong association owner":
				store.effects[fixture.effectID] = "intent.someone-else"
			}
			store.mu.Unlock()
			result := creator.Create(context.Background(), fixture.spec)
			requireStatusFixtureV2(t, result, CreationConflictManualV2)
			requireNoPermitFixtureV2(t, result)
			duplicate := newIntentFixtureV2(
				t, "intent.associations-duplicate", "effect-associations", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.associations-duplicate", "request.associations-duplicate",
			)
			store.replaceAuthorityV2(duplicate.authority)
			duplicateResult := creator.Create(context.Background(), duplicate.spec)
			requireStatusFixtureV2(t, duplicateResult, CreationConflictManualV2)
			requireNoPermitFixtureV2(t, duplicateResult)
		})
	}
}

func TestExactReinsertWaitsForOriginalTransactionDecisionV2(t *testing.T) {
	for _, commitOriginal := range []bool{true, false} {
		name := map[bool]string{true: "original committed", false: "original rolled back"}[commitOriginal]
		t.Run(name, func(t *testing.T) {
			fixture := newIntentFixtureV2(
				t, "intent.barrier", "effect-barrier", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.barrier", "request.barrier",
			)
			store := newMemoryIntentStoreV2(fixture.authority)
			creator, err := NewCreatorV2(store)
			if err != nil {
				t.Fatal(err)
			}
			store.configureUnknownV2(commitOriginal, ErrCommitUnknownV2)
			entered, release := store.configureBarrierV2()
			var releaseOnce sync.Once
			releaseBarrier := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseBarrier)

			firstResult := make(chan CreationResultV2, 1)
			go func() { firstResult <- creator.Create(context.Background(), fixture.spec) }()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("first transaction did not reach commit barrier")
			}
			secondResult := make(chan CreationResultV2, 1)
			go func() { secondResult <- creator.Create(context.Background(), fixture.spec) }()
			select {
			case result := <-secondResult:
				t.Fatalf("exact reinsert crossed unresolved barrier: %+v", result)
			case <-time.After(50 * time.Millisecond):
			}
			releaseBarrier()
			first := <-firstResult
			requireStatusFixtureV2(t, first, CreationUnknownV2)
			requireNoPermitFixtureV2(t, first)
			second := <-secondResult
			if commitOriginal {
				requireStatusFixtureV2(t, second, CreationExistingResolveOnlyV2)
				requireNoPermitFixtureV2(t, second)
			} else {
				requireStatusFixtureV2(t, second, CreationKnownNewDispatchPermitV2)
				permit, permitErr := second.DispatchPermitV2()
				if permitErr != nil || permit.ConsumeV2() != nil {
					t.Fatalf("rollback reinsert permit err=%v", permitErr)
				}
				third := creator.Create(context.Background(), fixture.spec)
				requireStatusFixtureV2(t, third, CreationExistingResolveOnlyV2)
				requireNoPermitFixtureV2(t, third)
			}
			_, _, _, rows := store.snapshotCountsV2()
			if rows != 1 {
				t.Fatalf("rows=%d", rows)
			}
		})
	}
}

func TestPreCommitFailureAndCanceledContextHaveNoPermitV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.unavailable", "effect-unavailable", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.unavailable", "request.unavailable",
	)
	store := newMemoryIntentStoreV2(fixture.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	store.configurePreCommitErrorV2(ErrPreCommitUnavailableV2)
	precommit := creator.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, precommit, CreationUnavailableV2)
	requireNoPermitFixtureV2(t, precommit)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result := creator.Create(canceled, fixture.spec)
	requireStatusFixtureV2(t, result, CreationUnavailableV2)
	requireNoPermitFixtureV2(t, result)
	_, _, _, rows := store.snapshotCountsV2()
	if rows != 0 {
		t.Fatalf("rows=%d", rows)
	}

	retry := creator.Create(context.Background(), fixture.spec)
	requireStatusFixtureV2(t, retry, CreationKnownNewDispatchPermitV2)
}

func TestDispatchPermitIsOpaqueNonSerializableAndTamperEvidentV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.permit", "effect-permit", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.permit", "request.permit",
	)
	store := newMemoryIntentStoreV2(fixture.authority)
	creator, err := NewCreatorV2(store)
	if err != nil {
		t.Fatal(err)
	}
	result := creator.Create(context.Background(), fixture.spec)
	permit, err := result.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}

	if err := (DispatchPermitV2{}).ConsumeV2(); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("zero permit error=%v", err)
	}
	tamperedState := &dispatchPermitStateV2{
		creator: permit.state.creator, intentSHA256: digestFixtureV2("different-intent"),
		mac: permit.state.mac,
	}
	tampered := DispatchPermitV2{state: tamperedState}
	if err := tampered.ConsumeV2(); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("tampered permit error=%v", err)
	}
	if _, err := json.Marshal(permit); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("JSON marshal error=%v", err)
	}
	if _, err := permit.MarshalBinary(); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("binary marshal error=%v", err)
	}
	if _, err := permit.MarshalText(); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("text marshal error=%v", err)
	}
	var destination DispatchPermitV2
	if err := destination.UnmarshalJSON([]byte("{}")); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("JSON unmarshal error=%v", err)
	}
	if err := destination.UnmarshalBinary([]byte("x")); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("binary unmarshal error=%v", err)
	}
	if err := destination.UnmarshalText([]byte("x")); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("text unmarshal error=%v", err)
	}
	if err := permit.ConsumeV2(); err != nil {
		t.Fatal(err)
	}
	if err := permit.ConsumeV2(); !errors.Is(err, ErrPermitSpentV2) {
		t.Fatalf("second consume error=%v", err)
	}
	if _, err := result.DispatchPermitV2(); err != nil {
		t.Fatalf("spent result unexpectedly invalid: %v", err)
	}
}

func TestPermitCreatorAndResultFormattingAlwaysRedactsSecretsV2(t *testing.T) {
	fixture := newIntentFixtureV2(
		t, "intent.format", "effect-format", "principal.alpha", "binding-alpha",
		"namespace.alpha", "idem.format", "request.format",
	)
	creator, err := NewCreatorV2(newMemoryIntentStoreV2(fixture.authority))
	if err != nil {
		t.Fatal(err)
	}
	marker := "INTENT_PERMIT_SECRET_MARKER_1234"
	copy(creator.processSecret[:], []byte(marker))
	secret := string(creator.processSecret[:])
	result := creator.Create(context.Background(), fixture.spec)
	permit, err := result.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{"permit": permit, "result": result, "creator": creator} {
		formatted := fmt.Sprintf("%v|%+v|%#v|%s|%q|%x|%X|%p", value, value, value, value, value, value, value, value)
		if strings.Contains(formatted, marker) || strings.Contains(formatted, secret) ||
			strings.Contains(formatted, permit.state.mac) || strings.Contains(formatted, permit.state.intentSHA256) {
			t.Fatalf("%s formatting leaked permit material: %s", name, formatted)
		}
	}
}

func TestCrashMatrixNeverReconstructsLostPermitV2(t *testing.T) {
	for _, consumeBeforeCrash := range []bool{false, true} {
		t.Run(map[bool]string{false: "lost before dispatch", true: "spent before wire"}[consumeBeforeCrash], func(t *testing.T) {
			fixture := newIntentFixtureV2(
				t, "intent.crash", "effect-crash", "principal.alpha", "binding-alpha",
				"namespace.alpha", "idem.crash", "request.crash",
			)
			store := newMemoryIntentStoreV2(fixture.authority)
			creator, err := NewCreatorV2(store)
			if err != nil {
				t.Fatal(err)
			}
			first := creator.Create(context.Background(), fixture.spec)
			requireStatusFixtureV2(t, first, CreationKnownNewDispatchPermitV2)
			if consumeBeforeCrash {
				permit, permitErr := first.DispatchPermitV2()
				if permitErr != nil || permit.ConsumeV2() != nil {
					t.Fatalf("permit err=%v", permitErr)
				}
			}
			restarted, restartErr := NewCreatorV2(store)
			if restartErr != nil {
				t.Fatal(restartErr)
			}
			afterCrash := restarted.Create(context.Background(), fixture.spec)
			requireStatusFixtureV2(t, afterCrash, CreationExistingResolveOnlyV2)
			requireNoPermitFixtureV2(t, afterCrash)
		})
	}
}
