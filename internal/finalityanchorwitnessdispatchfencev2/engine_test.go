package finalityanchorwitnessdispatchfencev2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestArmKnownNewExistingAndSharedOneShotPermitV2(t *testing.T) {
	store := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, store)
	spec := mustFenceSpecFixtureV2(t, "one-shot")
	first := engine.Arm(context.Background(), spec)
	if status := armStatusFixtureV2(t, first); status != ArmKnownNewPermitV2 {
		t.Fatalf("first status=%s", status)
	}
	fence, err := first.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	phase, err := fence.PhaseV2()
	if err != nil || phase != FencePhaseArmedV2 {
		t.Fatalf("phase=%q err=%v", phase, err)
	}
	permit, err := first.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	other := engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "one-shot-other"))
	otherFence, otherErr := other.ArmedFenceV2()
	if otherErr != nil || !errors.Is(engine.ConsumePermitForFenceV2(permit, otherFence), ErrPermitInvalidV2) {
		t.Fatalf("permit accepted a different fence: %v", otherErr)
	}
	copyPermit := permit
	if err = engine.ConsumePermitForFenceV2(permit, fence); err != nil {
		t.Fatal(err)
	}
	if err = engine.ConsumePermitForFenceV2(copyPermit, fence); !errors.Is(err, ErrPermitSpentV2) {
		t.Fatalf("copied permit second consume=%v", err)
	}
	if _, err = json.Marshal(permit); !errors.Is(err, ErrPermitNotSerializableV2) {
		t.Fatalf("permit marshal=%v", err)
	}

	second := engine.Arm(context.Background(), spec)
	if status := armStatusFixtureV2(t, second); status != ArmExistingExactV2 {
		t.Fatalf("second status=%s", status)
	}
	reloaded, err := second.ArmedFenceV2()
	if err != nil || !equalArmedFixtureV2(fence, reloaded) {
		t.Fatalf("existing fence mismatch err=%v", err)
	}
	requireNoArmedPermitFixtureV2(t, second)
}

func TestConcurrentArmMintsExactlyOnePermitV2(t *testing.T) {
	store := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, store)
	spec := mustFenceSpecFixtureV2(t, "concurrent")
	const workers = 100
	results := make(chan ArmResultV2, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- engine.Arm(context.Background(), spec)
		}()
	}
	group.Wait()
	close(results)
	var knownNew, existing int
	for result := range results {
		switch armStatusFixtureV2(t, result) {
		case ArmKnownNewPermitV2:
			knownNew++
			permit, err := result.DispatchPermitV2()
			fence, fenceErr := result.ArmedFenceV2()
			if err != nil || fenceErr != nil || engine.ConsumePermitForFenceV2(permit, fence) != nil {
				t.Fatalf("winner permit err=%v", err)
			}
		case ArmExistingExactV2:
			existing++
			requireNoArmedPermitFixtureV2(t, result)
		default:
			t.Fatal("unexpected concurrent status")
		}
	}
	if knownNew != 1 || existing != workers-1 {
		t.Fatalf("knownNew=%d existing=%d", knownNew, existing)
	}
}

func TestArmCommitUnknownNeverMintsPermitWhetherCommittedOrRolledBackV2(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed-%t", committed), func(t *testing.T) {
			store := newMemoryArmStoreV2()
			store.outerErr = fmt.Errorf("proxy: %w", errors.Join(errors.New("transport"), ErrCommitUnknownV2))
			store.commitOnOuterError = committed
			engine := mustArmEngineFixtureV2(t, store)
			spec := mustFenceSpecFixtureV2(t, fmt.Sprintf("unknown-%t", committed))
			unknown := engine.Arm(context.Background(), spec)
			if status := armStatusFixtureV2(t, unknown); status != ArmUnknownV2 {
				t.Fatalf("unknown status=%s", status)
			}
			requireNoArmedPermitFixtureV2(t, unknown)
			store.outerErr = nil
			retry := engine.Arm(context.Background(), spec)
			want := ArmKnownNewPermitV2
			if committed {
				want = ArmExistingExactV2
			}
			if status := armStatusFixtureV2(t, retry); status != want {
				t.Fatalf("retry status=%s want=%s", status, want)
			}
		})
	}
}

func TestArmRejectsProtectedAuthorityMismatchAndInvalidInputsV2(t *testing.T) {
	store := newMemoryArmStoreV2()
	store.authorityMutator = func(fields *ProtectedArmAuthorityFieldsV2) {
		fields.MutationRequestSHA256 = digestFixtureV2([]byte("different"))
	}
	engine := mustArmEngineFixtureV2(t, store)
	if status := armStatusFixtureV2(t, engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "mismatch"))); status != ArmConflictManualV2 {
		t.Fatalf("mismatch status=%s", status)
	}
	if len(store.byIntent) != 0 {
		t.Fatal("authority mismatch inserted a fence")
	}
	if status := armStatusFixtureV2(t, engine.Arm(nil, FenceSpecV2{})); status != ArmUnavailableV2 {
		t.Fatalf("nil context status=%s", status)
	}
	if status := armStatusFixtureV2(t, engine.Arm(context.Background(), FenceSpecV2{})); status != ArmConflictManualV2 {
		t.Fatalf("zero spec status=%s", status)
	}
	if _, err := NewArmEngineV2(nil); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil store constructor=%v", err)
	}
}

func TestArmNeverProjectsConsumedSlotBackToExistingArmedV2(t *testing.T) {
	store := newMemoryArmStoreV2()
	spec := mustFenceSpecFixtureV2(t, "consumed-terminal")
	fields, err := spec.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	store.consumed[fields.IntentID] = true
	engine := mustArmEngineFixtureV2(t, store)
	result := engine.Arm(context.Background(), spec)
	if status := armStatusFixtureV2(t, result); status != ArmConflictManualV2 {
		t.Fatalf("status=%s", status)
	}
	requireNoArmedPermitFixtureV2(t, result)
}

func TestArmResultAndPermitTamperFailClosedV2(t *testing.T) {
	store := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, store)
	result := engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "tamper"))
	permit, permitErr := result.DispatchPermitV2()
	fence, fenceErr := result.ArmedFenceV2()
	if permitErr != nil || fenceErr != nil {
		t.Fatalf("fixture permit=%v fence=%v", permitErr, fenceErr)
	}
	tamperedBinding := *result.binding
	tamperedBinding.seal = digestFixtureV2([]byte("wrong-result"))
	tamperedResult := ArmResultV2{binding: &tamperedBinding}
	if _, err := tamperedResult.StatusV2(); err == nil {
		t.Fatal("tampered result accepted")
	}
	tamperedState := *permit.state
	tamperedState.mac = digestFixtureV2([]byte("wrong-permit"))
	tamperedPermit := ArmedDispatchPermitV2{state: &tamperedState}
	if err := engine.ConsumePermitForFenceV2(tamperedPermit, fence); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("tampered permit=%v", err)
	}
}

func TestCopiedPermitConcurrentConsumeHasExactlyOneWinnerV2(t *testing.T) {
	engine := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	result := engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "permit-copy-race"))
	fence, fenceErr := result.ArmedFenceV2()
	permit, permitErr := result.DispatchPermitV2()
	if fenceErr != nil || permitErr != nil {
		t.Fatalf("fixture fence=%v permit=%v", fenceErr, permitErr)
	}

	const workers = 100
	errorsSeen := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		copyPermit := permit
		go func() {
			defer group.Done()
			errorsSeen <- engine.ConsumePermitForFenceV2(copyPermit, fence)
		}()
	}
	group.Wait()
	close(errorsSeen)
	winners, spent := 0, 0
	for err := range errorsSeen {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrPermitSpentV2):
			spent++
		default:
			t.Fatalf("unexpected consume error=%v", err)
		}
	}
	if winners != 1 || spent != workers-1 {
		t.Fatalf("winners=%d spent=%d", winners, spent)
	}
}

func TestTrustedEngineRejectsSelfConsistentPermitFromFakeIssuerV2(t *testing.T) {
	spec := mustFenceSpecFixtureV2(t, "issuer-binding")
	trusted := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	trustedResult := trusted.Arm(context.Background(), spec)
	trustedFence, err := trustedResult.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	fake := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	fakeResult := fake.Arm(context.Background(), spec)
	fakeFence, fakeFenceErr := fakeResult.ArmedFenceV2()
	fakePermit, fakePermitErr := fakeResult.DispatchPermitV2()
	if fakeFenceErr != nil || fakePermitErr != nil || !equalArmedFixtureV2(trustedFence, fakeFence) {
		t.Fatalf("fake fixture did not mint the same fence identity: fence=%v permit=%v", fakeFenceErr, fakePermitErr)
	}
	if err = trusted.ConsumePermitForFenceV2(fakePermit, trustedFence); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("trusted engine accepted fake issuer permit: %v", err)
	}
}

func TestPermitEngineAndResultFormattingAlwaysRedactsSecretsV2(t *testing.T) {
	engine := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	marker := "FENCE_PERMIT_SECRET_MARKER_12345"
	copy(engine.processSecret[:], []byte(marker))
	secret := string(engine.processSecret[:])
	result := engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "format-redaction"))
	permit, err := result.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"permit": permit,
		"result": result,
		"engine": engine,
	} {
		formatted := fmt.Sprintf("%v|%+v|%#v|%s|%q|%x|%X|%p", value, value, value, value, value, value, value, value)
		if strings.Contains(formatted, marker) || strings.Contains(formatted, secret) || strings.Contains(formatted, permit.state.mac) ||
			strings.Contains(formatted, permit.state.fenceSHA256) {
			t.Fatalf("%s formatting leaked permit material: %s", name, formatted)
		}
	}
}
