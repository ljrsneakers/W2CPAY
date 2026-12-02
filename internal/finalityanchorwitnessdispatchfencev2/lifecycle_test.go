package finalityanchorwitnessdispatchfencev2

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

type callbackShapeArmStoreV2 struct {
	base     *memoryArmStoreV2
	mode     string
	outerErr error
	late     chan struct{}
	lateDone chan struct{}
	entered  chan struct{}
	release  chan struct{}
}

func (store *callbackShapeArmStoreV2) WithLinearizableFenceArm(
	_ context.Context,
	_ FenceSpecV2,
	fn func(ArmTransactionV2) error,
) error {
	tx := &memoryArmTransactionV2{store: store.base}
	call := func() error { return fn(tx) }
	commit := func() { tx.commitV2() }
	switch store.mode {
	case "zero":
		return store.outerErr
	case "twice":
		_ = call()
		_ = call()
		commit()
		return store.outerErr
	case "concurrent":
		var group sync.WaitGroup
		group.Add(2)
		go func() { defer group.Done(); _ = call() }()
		go func() { defer group.Done(); _ = call() }()
		group.Wait()
		commit()
		return store.outerErr
	case "escaped":
		blocking := &blockingArmTxV2{delegate: tx, entered: store.entered, release: store.release}
		go func() {
			_ = fn(blocking)
		}()
		<-store.entered
		return store.outerErr
	case "late", "one-then-late":
		if store.mode == "one-then-late" {
			_ = call()
			commit()
		}
		go func() {
			<-store.late
			_ = call()
			close(store.lateDone)
		}()
		return store.outerErr
	case "panic":
		func() {
			defer func() { _ = recover() }()
			_ = fn(panickingArmTxV2{})
		}()
		return store.outerErr
	case "ignored-error":
		_ = call()
		return store.outerErr
	default:
		if err := call(); err != nil {
			return err
		}
		commit()
		return store.outerErr
	}
}

type panickingArmTxV2 struct{}

type blockingArmTxV2 struct {
	delegate *memoryArmTransactionV2
	entered  chan struct{}
	release  chan struct{}
}

func (tx *blockingArmTxV2) LoadCurrentArmAuthorityForUpdate(
	ctx context.Context,
	spec FenceSpecV2,
) (ProtectedArmAuthorityV2, error) {
	close(tx.entered)
	<-tx.release
	return tx.delegate.LoadCurrentArmAuthorityForUpdate(ctx, spec)
}

func (tx *blockingArmTxV2) InsertOrLoadArmedFence(
	ctx context.Context,
	fence ArmedFenceV2,
) (ArmSlotV2, error) {
	return tx.delegate.InsertOrLoadArmedFence(ctx, fence)
}

func (panickingArmTxV2) LoadCurrentArmAuthorityForUpdate(
	context.Context,
	FenceSpecV2,
) (ProtectedArmAuthorityV2, error) {
	panic("arm callback panic")
}

func (panickingArmTxV2) InsertOrLoadArmedFence(
	context.Context,
	ArmedFenceV2,
) (ArmSlotV2, error) {
	panic("unreachable")
}

func TestArmCallbackLifecycleViolationsNeverMintPermitV2(t *testing.T) {
	for _, mode := range []string{"zero", "twice", "concurrent", "escaped", "panic", "late"} {
		t.Run(mode, func(t *testing.T) {
			store := &callbackShapeArmStoreV2{base: newMemoryArmStoreV2(), mode: mode}
			if mode == "late" {
				store.late, store.lateDone = make(chan struct{}), make(chan struct{})
			}
			engine := mustArmEngineFixtureV2(t, store)
			if mode == "escaped" {
				store.entered, store.release = make(chan struct{}), make(chan struct{})
				engine.afterGateClosed = func() { close(store.release) }
			}
			result := engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "lifecycle-"+mode))
			if mode == "late" {
				close(store.late)
				<-store.lateDone
			}
			if status := armStatusFixtureV2(t, result); status != ArmUnknownV2 {
				t.Fatalf("status=%s", status)
			}
			requireNoArmedPermitFixtureV2(t, result)
		})
	}
}

func TestArmIgnoredCallbackErrorAndUnknownPriorityV2(t *testing.T) {
	base := newMemoryArmStoreV2()
	base.authorityMutator = func(fields *ProtectedArmAuthorityFieldsV2) {
		fields.DurableIntentSHA256 = digestFixtureV2([]byte("wrong-durable-intent"))
	}
	ignored := &callbackShapeArmStoreV2{base: base, mode: "ignored-error"}
	engine := mustArmEngineFixtureV2(t, ignored)
	if status := armStatusFixtureV2(t, engine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "ignored-error"))); status != ArmUnknownV2 {
		t.Fatalf("ignored callback error status=%s", status)
	}
	unknown := &callbackShapeArmStoreV2{
		base: newMemoryArmStoreV2(), mode: "twice",
		outerErr: errors.Join(errors.New("transport"), ErrCommitUnknownV2),
	}
	unknownEngine := mustArmEngineFixtureV2(t, unknown)
	if status := armStatusFixtureV2(t, unknownEngine.Arm(context.Background(), mustFenceSpecFixtureV2(t, "unknown-priority"))); status != ArmUnknownV2 {
		t.Fatalf("commit unknown lost priority: %s", status)
	}
}

type postWriteMismatchArmStoreV2 struct{ base *memoryArmStoreV2 }

type postWriteMismatchArmTxV2 struct{ delegate *memoryArmTransactionV2 }

func (store *postWriteMismatchArmStoreV2) WithLinearizableFenceArm(
	_ context.Context,
	_ FenceSpecV2,
	fn func(ArmTransactionV2) error,
) error {
	store.base.mu.Lock()
	defer store.base.mu.Unlock()
	tx := &memoryArmTransactionV2{store: store.base}
	_ = fn(&postWriteMismatchArmTxV2{delegate: tx})
	tx.commitV2()
	return nil
}

func (tx *postWriteMismatchArmTxV2) LoadCurrentArmAuthorityForUpdate(
	ctx context.Context,
	spec FenceSpecV2,
) (ProtectedArmAuthorityV2, error) {
	return tx.delegate.LoadCurrentArmAuthorityForUpdate(ctx, spec)
}

func (tx *postWriteMismatchArmTxV2) InsertOrLoadArmedFence(
	ctx context.Context,
	fence ArmedFenceV2,
) (ArmSlotV2, error) {
	if _, err := tx.delegate.InsertOrLoadArmedFence(ctx, fence); err != nil {
		return ArmSlotV2{}, err
	}
	return ArmSlotV2{}, nil
}

func TestArmSwallowedPostWriteMismatchIsUnknownV2(t *testing.T) {
	base := newMemoryArmStoreV2()
	engine := mustArmEngineFixtureV2(t, &postWriteMismatchArmStoreV2{base: base})
	spec := mustFenceSpecFixtureV2(t, "swallowed-post-write")
	result := engine.Arm(context.Background(), spec)
	if status := armStatusFixtureV2(t, result); status != ArmUnknownV2 {
		t.Fatalf("status=%s", status)
	}
	requireNoArmedPermitFixtureV2(t, result)
	fields, _ := spec.FieldsV2()
	if _, committed := base.byIntent[fields.IntentID]; !committed {
		t.Fatal("dishonest Store did not commit the staged ARMED row")
	}
}

type callbackShapeConsumptionStoreV2 struct {
	base     *memoryConsumptionStoreV2
	mode     string
	outerErr error
	late     chan struct{}
	lateDone chan struct{}
	entered  chan struct{}
	release  chan struct{}
}

type postWriteMismatchConsumptionStoreV2 struct{ base *memoryConsumptionStoreV2 }

type postWriteMismatchConsumptionTxV2 struct{ delegate *memoryConsumptionTxV2 }

func (store *postWriteMismatchConsumptionStoreV2) WithLinearizableFenceConsumption(
	_ context.Context,
	_ ConsumptionExpectationV2,
	fn func(ConsumptionTransactionV2) error,
) error {
	store.base.mu.Lock()
	defer store.base.mu.Unlock()
	tx := &memoryConsumptionTxV2{store: store.base}
	_ = fn(&postWriteMismatchConsumptionTxV2{delegate: tx})
	tx.commitV2()
	return nil
}

func (tx *postWriteMismatchConsumptionTxV2) LoadExactStoredConsumptionForUpdate(
	ctx context.Context,
	expectation ConsumptionExpectationV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	return tx.delegate.LoadExactStoredConsumptionForUpdate(ctx, expectation)
}

func (tx *postWriteMismatchConsumptionTxV2) LoadFenceForConsumptionForUpdate(
	ctx context.Context,
	expectation ConsumptionExpectationV2,
) (ConsumptionFenceSlotV2, error) {
	return tx.delegate.LoadFenceForConsumptionForUpdate(ctx, expectation)
}

func (tx *postWriteMismatchConsumptionTxV2) ConsumeArmedFence(
	ctx context.Context,
	armed ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumedFenceV2, error) {
	if _, err := tx.delegate.ConsumeArmedFence(ctx, armed, stored); err != nil {
		return ConsumedFenceV2{}, err
	}
	return ConsumedFenceV2{}, nil
}

func TestConsumptionSwallowedPostWriteMismatchIsUnknownV2(t *testing.T) {
	base, stored := consumptionStoreFixtureV2(t, "swallowed-post-write")
	resolver, err := NewConsumptionResolverV2(&postWriteMismatchConsumptionStoreV2{base: base})
	if err != nil {
		t.Fatal(err)
	}
	result := resolver.ResolveConsumption(context.Background(), stored)
	if status := consumptionStatusFixtureV2(t, result); status != ConsumptionUnknownV2 {
		t.Fatalf("status=%s", status)
	}
	if _, err = result.ConsumedFenceV2(); err == nil {
		t.Fatal("unknown result exposed a terminal fence")
	}
	kind, _, _, err := base.slot.snapshotV2()
	if err != nil || kind != ConsumptionFenceConsumedV2 {
		t.Fatalf("dishonest Store did not commit staged CONSUMED row: kind=%s err=%v", kind, err)
	}
}

func (store *callbackShapeConsumptionStoreV2) WithLinearizableFenceConsumption(
	_ context.Context,
	_ ConsumptionExpectationV2,
	fn func(ConsumptionTransactionV2) error,
) error {
	tx := &memoryConsumptionTxV2{store: store.base}
	call := func() error { return fn(tx) }
	commit := func() { tx.commitV2() }
	switch store.mode {
	case "zero":
		return store.outerErr
	case "twice":
		_ = call()
		_ = call()
		commit()
		return store.outerErr
	case "concurrent":
		var group sync.WaitGroup
		group.Add(2)
		go func() { defer group.Done(); _ = call() }()
		go func() { defer group.Done(); _ = call() }()
		group.Wait()
		commit()
		return store.outerErr
	case "escaped":
		blocking := &blockingConsumptionTxV2{delegate: tx, entered: store.entered, release: store.release}
		go func() { _ = fn(blocking) }()
		<-store.entered
		return store.outerErr
	case "late", "one-then-late":
		if store.mode == "one-then-late" {
			_ = call()
			commit()
		}
		go func() {
			<-store.late
			_ = call()
			close(store.lateDone)
		}()
		return store.outerErr
	case "panic":
		func() {
			defer func() { _ = recover() }()
			_ = fn(panickingConsumptionTxV2{})
		}()
		return store.outerErr
	default:
		if err := call(); err != nil {
			return err
		}
		commit()
		return store.outerErr
	}
}

type panickingConsumptionTxV2 struct{}

type blockingConsumptionTxV2 struct {
	delegate *memoryConsumptionTxV2
	entered  chan struct{}
	release  chan struct{}
}

func (tx *blockingConsumptionTxV2) LoadExactStoredConsumptionForUpdate(
	ctx context.Context,
	expectation ConsumptionExpectationV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	close(tx.entered)
	<-tx.release
	return tx.delegate.LoadExactStoredConsumptionForUpdate(ctx, expectation)
}

func (tx *blockingConsumptionTxV2) LoadFenceForConsumptionForUpdate(
	ctx context.Context,
	expectation ConsumptionExpectationV2,
) (ConsumptionFenceSlotV2, error) {
	return tx.delegate.LoadFenceForConsumptionForUpdate(ctx, expectation)
}

func (tx *blockingConsumptionTxV2) ConsumeArmedFence(
	ctx context.Context,
	armed ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumedFenceV2, error) {
	return tx.delegate.ConsumeArmedFence(ctx, armed, stored)
}

func (panickingConsumptionTxV2) LoadFenceForConsumptionForUpdate(
	context.Context,
	ConsumptionExpectationV2,
) (ConsumptionFenceSlotV2, error) {
	panic("consumption callback panic")
}

func (panickingConsumptionTxV2) LoadExactStoredConsumptionForUpdate(
	context.Context,
	ConsumptionExpectationV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	panic("unreachable")
}

func (panickingConsumptionTxV2) ConsumeArmedFence(
	context.Context,
	ArmedFenceV2,
	finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (ConsumedFenceV2, error) {
	panic("unreachable")
}

func TestConsumptionCallbackLifecycleViolationsNeverReturnTerminalV2(t *testing.T) {
	for _, mode := range []string{"zero", "twice", "concurrent", "escaped", "panic", "late"} {
		t.Run(mode, func(t *testing.T) {
			base, stored := consumptionStoreFixtureV2(t, "consumption-lifecycle-"+mode)
			shape := &callbackShapeConsumptionStoreV2{base: base, mode: mode}
			if mode == "late" {
				shape.late, shape.lateDone = make(chan struct{}), make(chan struct{})
			}
			resolver, _ := NewConsumptionResolverV2(shape)
			if mode == "escaped" {
				shape.entered, shape.release = make(chan struct{}), make(chan struct{})
				resolver.afterGateClosed = func() { close(shape.release) }
			}
			result := resolver.ResolveConsumption(context.Background(), stored)
			if mode == "late" {
				close(shape.late)
				<-shape.lateDone
			}
			if status := consumptionStatusFixtureV2(t, result); status != ConsumptionUnknownV2 {
				t.Fatalf("status=%s", status)
			}
			if _, err := result.ConsumedFenceV2(); err == nil {
				t.Fatal("lifecycle violation exposed terminal fence")
			}
		})
	}
}

func TestLateCallbackBeforeResultValidationStaysPendingOrUnknownV2(t *testing.T) {
	t.Run("arm wrapper", func(t *testing.T) {
		shape := &callbackShapeArmStoreV2{
			base: newMemoryArmStoreV2(), mode: "one-then-late",
			late: make(chan struct{}), lateDone: make(chan struct{}),
		}
		engine := mustArmEngineFixtureV2(t, shape)
		delegate := &armedEndpointStoreFixtureV2{engine: engine}
		wrapper, err := NewFencedCurrentEndpointStoreV2(engine, delegate)
		if err != nil {
			t.Fatal(err)
		}
		wrapper.afterArm = func() { close(shape.late); <-shape.lateDone }
		ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
		defer cancel()
		err = wrapper.WithCurrentEndpointForDispatch(ctx, selectorFixtureV2("late-before-status"), func(
			finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2,
		) error {
			return nil
		})
		if !errors.Is(err, finalityanchorwitnessdispatchv2.ErrStoreFencePendingV2) || delegate.calls.Load() != 0 {
			t.Fatalf("error=%v delegate=%d", err, delegate.calls.Load())
		}
	})

	t.Run("consumption resolver", func(t *testing.T) {
		base, stored := consumptionStoreFixtureV2(t, "late-consumption-status")
		shape := &callbackShapeConsumptionStoreV2{
			base: base, mode: "one-then-late",
			late: make(chan struct{}), lateDone: make(chan struct{}),
		}
		resolver, _ := NewConsumptionResolverV2(shape)
		resolver.afterStoreReturn = func() { close(shape.late); <-shape.lateDone }
		result := resolver.ResolveConsumption(context.Background(), stored)
		if status := consumptionStatusFixtureV2(t, result); status != ConsumptionUnknownV2 {
			t.Fatalf("status=%s", status)
		}
	})
}

var _ TransactionalArmStoreV2 = (*callbackShapeArmStoreV2)(nil)
var _ TransactionalArmStoreV2 = (*postWriteMismatchArmStoreV2)(nil)
var _ ArmTransactionV2 = panickingArmTxV2{}
var _ ArmTransactionV2 = (*postWriteMismatchArmTxV2)(nil)
var _ TransactionalConsumptionStoreV2 = (*callbackShapeConsumptionStoreV2)(nil)
var _ TransactionalConsumptionStoreV2 = (*postWriteMismatchConsumptionStoreV2)(nil)
var _ ConsumptionTransactionV2 = panickingConsumptionTxV2{}
var _ ConsumptionTransactionV2 = (*postWriteMismatchConsumptionTxV2)(nil)
