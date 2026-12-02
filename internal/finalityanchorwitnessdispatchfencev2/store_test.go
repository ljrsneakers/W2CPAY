package finalityanchorwitnessdispatchfencev2

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type armedEndpointStoreFixtureV2 struct {
	engine        *ArmEngineV2
	calls         atomic.Int32
	callbackCalls atomic.Int32
	fence         ArmedFenceV2
	err           error
	zeroCallback  bool
}

func (store *armedEndpointStoreFixtureV2) BoundArmEngineV2() *ArmEngineV2 { return store.engine }

func (store *armedEndpointStoreFixtureV2) WithArmedCurrentEndpointForDispatch(
	_ context.Context,
	fence ArmedFenceV2,
	permit ArmedDispatchPermitV2,
	fn func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
) error {
	store.calls.Add(1)
	if err := store.engine.ConsumePermitForFenceV2(permit, fence); err != nil {
		return err
	}
	store.fence = fence
	if store.err != nil {
		return store.err
	}
	if store.zeroCallback {
		return nil
	}
	store.callbackCalls.Add(1)
	return fn(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2{})
}

func TestFencedStoreArmsConsumesSecondPermitThenDelegatesOnceV2(t *testing.T) {
	armStore := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, armStore)
	delegate := &armedEndpointStoreFixtureV2{engine: engine}
	wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	callbackCalls := 0
	if err = wrapper.WithCurrentEndpointForDispatch(
		ctx,
		selectorFixtureV2("wrapper"),
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
			callbackCalls++
			return nil
		},
	); err != nil {
		t.Fatal(err)
	}
	if armStore.calls.Load() != 1 || delegate.calls.Load() != 1 || callbackCalls != 1 {
		t.Fatalf("arm=%d delegate=%d callback=%d", armStore.calls.Load(), delegate.calls.Load(), callbackCalls)
	}
	fields, err := delegate.fence.FieldsV2()
	if err != nil || fields.IntentID != "intent.wrapper" {
		t.Fatalf("delegated fence=%+v err=%v", fields, err)
	}

	if err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("wrapper"), func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		return nil
	}); !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2) {
		t.Fatalf("existing ARMED error=%v", err)
	}
	if delegate.calls.Load() != 1 {
		t.Fatalf("existing ARMED delegated calls=%d", delegate.calls.Load())
	}
}

func TestFencedStoreKnownArmZeroCallbackAlwaysStaysPendingV2(t *testing.T) {
	for _, test := range []struct {
		name         string
		delegateErr  error
		zeroCallback bool
	}{
		{name: "missing fence", delegateErr: ErrFenceConflictV2},
		{name: "consumed fence", delegateErr: ErrStoreInvariantV2},
		{name: "provider unavailable", delegateErr: ErrPreCommitUnavailableV2},
		{name: "nil zero callback", zeroCallback: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			armStore := newMemoryArmStoreV2()
			engine := mustArmEngineFixtureV2(t, armStore)
			delegate := &armedEndpointStoreFixtureV2{engine: engine, err: test.delegateErr, zeroCallback: test.zeroCallback}
			wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
			defer cancel()
			err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("zero-"+strings.ReplaceAll(test.name, " ", "-")), func(
				finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
			) error {
				return nil
			})
			if !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2) ||
				delegate.calls.Load() != 1 || delegate.callbackCalls.Load() != 0 {
				t.Fatalf("error=%v delegate=%d callback=%d", err, delegate.calls.Load(), delegate.callbackCalls.Load())
			}
		})
	}
}

func TestFencedStoreArmHasIndependentDeadlineAndPostArmRecheckV2(t *testing.T) {
	armStore := newMemoryArmStoreV2()
	armStore.afterCallback = func() { time.Sleep(25 * time.Millisecond) }
	engine := mustArmEngineFixtureV2(t, armStore)
	delegate := &armedEndpointStoreFixtureV2{engine: engine}
	wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
	if err != nil {
		t.Fatal(err)
	}
	wrapper.preWireBudget = 100 * time.Millisecond
	wrapper.armBudget = 50 * time.Millisecond
	wrapper.postArmBudget = 140 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("post-arm-budget"), func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		return nil
	})
	remaining := time.Duration(armStore.deadlineNanos.Load())
	if !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2) ||
		remaining <= 0 || remaining > wrapper.armBudget || delegate.calls.Load() != 0 || len(armStore.byIntent) != 1 {
		t.Fatalf("error=%v armDeadline=%s delegate=%d fences=%d", err, remaining, delegate.calls.Load(), len(armStore.byIntent))
	}
}

func TestFencedStoreRejectsInsufficientBudgetBeforeArmV2(t *testing.T) {
	armStore := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, armStore)
	wrapper, err := NewFencedCurrentEndpointStoreV2(
		engine,
		&armedEndpointStoreFixtureV2{engine: engine},
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), FencePreWireBudgetV2-time.Second)
	defer cancel()
	err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("budget"), func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		return nil
	})
	if !errors.Is(err, ErrPreWireBudgetV2) || armStore.calls.Load() != 0 || len(armStore.byIntent) != 0 {
		t.Fatalf("error=%v armCalls=%d fences=%d", err, armStore.calls.Load(), len(armStore.byIntent))
	}
}

func TestFencedStoreMapsArmCommitUnknownAndNeverDelegatesV2(t *testing.T) {
	armStore := newMemoryArmStoreV2()
	armStore.outerErr = ErrCommitUnknownV2
	armStore.commitOnOuterError = true
	engine := mustArmEngineFixtureV2(t, armStore)
	delegate := &armedEndpointStoreFixtureV2{engine: engine}
	wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("unknown"), func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		return nil
	})
	if !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreCommitUnknownV2) || delegate.calls.Load() != 0 {
		t.Fatalf("error=%v delegate=%d", err, delegate.calls.Load())
	}
}

func TestFencedStoreConstructorAndInputValidationV2(t *testing.T) {
	engine := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	delegate := &armedEndpointStoreFixtureV2{engine: engine}
	if _, err := NewFencedCurrentEndpointStoreV2(nil, delegate); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil armer=%v", err)
	}
	if _, err := NewFencedCurrentEndpointStoreV2(engine, nil); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("nil delegate=%v", err)
	}
	other := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	if _, err := NewFencedCurrentEndpointStoreV2(engine, &armedEndpointStoreFixtureV2{engine: other}); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("mismatched trusted engine=%v", err)
	}
}

func TestArmedDelegateRejectsRawOrFakeIssuerPermitBeforeCallbackV2(t *testing.T) {
	spec := mustFenceSpecFixtureV2(t, "raw-delegate")
	trusted := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	trustedResult := trusted.Arm(context.Background(), spec)
	fence, err := trustedResult.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	delegate := &armedEndpointStoreFixtureV2{engine: trusted}
	callbackCalls := 0
	if err = delegate.WithArmedCurrentEndpointForDispatch(
		context.Background(), fence, ArmedDispatchPermitV2{}, func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			callbackCalls++
			return nil
		},
	); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("zero raw permit error=%v", err)
	}
	fake := mustArmEngineFixtureV2(t, newMemoryArmStoreV2())
	fakeResult := fake.Arm(context.Background(), spec)
	fakePermit, fakePermitErr := fakeResult.DispatchPermitV2()
	if fakePermitErr != nil {
		t.Fatal(fakePermitErr)
	}
	if err = delegate.WithArmedCurrentEndpointForDispatch(
		context.Background(), fence, fakePermit, func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			callbackCalls++
			return nil
		},
	); !errors.Is(err, ErrPermitInvalidV2) || callbackCalls != 0 {
		t.Fatalf("fake issuer error=%v callbacks=%d", err, callbackCalls)
	}
}

func TestFencedStoreReturnsPrivateCallbackErrorByIdentityV2(t *testing.T) {
	armStore := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, armStore)
	delegate := &armedEndpointStoreFixtureV2{engine: engine}
	wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
	if err != nil {
		t.Fatal(err)
	}
	privateErr := errors.New("private callback sentinel")
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("callback-identity"), func(
		finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
	) error {
		return privateErr
	})
	if err != privateErr {
		t.Fatalf("callback identity lost: got=%v", err)
	}
}

var _ ArmedEndpointStoreV2 = (*armedEndpointStoreFixtureV2)(nil)

func TestFrozenFenceBudgetRelationshipsV2(t *testing.T) {
	for _, budget := range []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{name: "dispatch", got: finalityanchorwitnessdispatchv2.DispatchBudgetV2, want: 75 * time.Second},
		{name: "pre-wire", got: FencePreWireBudgetV2, want: 70 * time.Second},
		{name: "arm", got: FenceArmBudgetV2, want: 10 * time.Second},
		{name: "post-arm", got: FencePostArmBudgetV2, want: 60 * time.Second},
		{name: "callback", got: finalityanchorwitnessdispatchv2.MinimumCallbackBudgetV2, want: 55 * time.Second},
	} {
		if budget.got != budget.want {
			t.Fatalf("%s budget drift: got=%s want=%s", budget.name, budget.got, budget.want)
		}
	}
	if FencePreWireBudgetV2 != FenceArmBudgetV2+FencePostArmBudgetV2 ||
		finalityanchorwitnessdispatchv2.DispatchBudgetV2-FencePreWireBudgetV2 != 5*time.Second ||
		FencePostArmBudgetV2-finalityanchorwitnessdispatchv2.MinimumCallbackBudgetV2 != 5*time.Second {
		t.Fatalf("budget drift dispatch=%s pre=%s arm=%s post=%s callback=%s",
			finalityanchorwitnessdispatchv2.DispatchBudgetV2, FencePreWireBudgetV2, FenceArmBudgetV2,
			FencePostArmBudgetV2, finalityanchorwitnessdispatchv2.MinimumCallbackBudgetV2)
	}
}
