package migration

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction struct {
	mu          sync.Mutex
	trace       []string
	truth       schema56PostgresAdminPlaneCrashLiveTruth
	persistence schema56PostgresAdminPlanePreMarkerBootstrapPersistence
	failAt      string
	panicAt     string
	record      schema56PostgresAdminPlaneCrashRecord
	stageCalls  int
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) step(
	name string,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if capability.state == nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	fake.trace = append(fake.trace, name)
	if fake.panicAt == name {
		panic("pre-marker bootstrap fake panic")
	}
	if fake.failAt == name {
		return errors.New("pre-marker bootstrap fake failure")
	}
	return nil
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) validateSessionAndClean55(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	if err := fake.step("session", capability); err != nil {
		return err
	}
	if capability.state.transitionSHA256 != transition.key.manifestSHA256 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) lockCompleteSchema55(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
) error {
	return fake.step("locks", capability)
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) auditCompleteSchema55(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	_ schema56PostgresAdminPlaneCrashTransition,
) (schema56PostgresAdminPlaneCrashLiveTruth, error) {
	if err := fake.step("audit", capability); err != nil {
		return schema56PostgresAdminPlaneCrashLiveTruth{}, err
	}
	return fake.truth, nil
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) classifyBootstrapPersistence(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlanePreMarkerBootstrapPersistence, error) {
	if err := fake.step("classify", capability); err != nil {
		return 0, err
	}
	fake.mu.Lock()
	fake.record = record
	fake.mu.Unlock()
	return fake.persistence, nil
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) stageExactBootstrapAndStopped55(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if err := fake.step("stage", capability); err != nil {
		return err
	}
	fake.mu.Lock()
	fake.stageCalls++
	fake.record = record
	fake.mu.Unlock()
	return nil
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction) verifyExactBootstrapAndStopped55(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if err := fake.step("verify", capability); err != nil {
		return err
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.record != record {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

type schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver struct {
	mu             sync.Mutex
	transaction    *schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction
	applyCalls     int
	callbackCount  int
	commit         bool
	outerErr       error
	swallowPanic   bool
	nilTransaction bool
	late           bool
	lateRelease    chan struct{}
	lateDone       chan struct{}
	records        []schema56PostgresAdminPlaneCrashRecord
	truth          schema56PostgresAdminPlaneCrashLiveTruth
	persistence    schema56PostgresAdminPlanePreMarkerBootstrapPersistence
	resolveErr     error
	resolveHook    func(*schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver)
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) withAtomicPreMarkerBootstrap(
	ctx context.Context,
	_ schema56PostgresAdminPlaneCrashTransition,
	callback func(schema56PostgresAdminPlanePreMarkerBootstrapTransaction) error,
) (resultErr error) {
	fake.mu.Lock()
	fake.applyCalls++
	callbackCount := fake.callbackCount
	transaction := fake.transaction
	fake.mu.Unlock()
	if fake.late {
		go func() {
			defer close(fake.lateDone)
			<-fake.lateRelease
			_ = callback(transaction)
		}()
		return fake.outerErr
	}
	if fake.swallowPanic {
		defer func() {
			if recover() != nil {
				resultErr = fake.outerErr
			}
		}()
	}
	for attempt := 0; attempt < callbackCount; attempt++ {
		var value schema56PostgresAdminPlanePreMarkerBootstrapTransaction = transaction
		if fake.nilTransaction {
			value = nil
		}
		if err := callback(value); err != nil {
			resultErr = err
		}
	}
	if resultErr == nil && fake.outerErr != nil {
		resultErr = fake.outerErr
	}
	if fake.commit && transaction != nil {
		transaction.mu.Lock()
		record := transaction.record
		truth := transaction.truth
		transaction.mu.Unlock()
		if record != (schema56PostgresAdminPlaneCrashRecord{}) {
			fake.mu.Lock()
			fake.records = []schema56PostgresAdminPlaneCrashRecord{record}
			fake.truth = truth
			fake.persistence = schema56PostgresAdminPlanePreMarkerBootstrapExact
			fake.mu.Unlock()
		}
	}
	return resultErr
}

func (fake *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) resolveFreshPreMarkerBootstrap(
	ctx context.Context,
	_ schema56PostgresAdminPlaneCrashKey,
	_ schema56PostgresAdminPlaneCrashOwner,
) (
	[]schema56PostgresAdminPlaneCrashRecord,
	schema56PostgresAdminPlaneCrashLiveTruth,
	schema56PostgresAdminPlanePreMarkerBootstrapPersistence,
	error,
) {
	if ctx == nil || ctx.Err() != nil {
		return nil, schema56PostgresAdminPlaneCrashLiveTruth{}, 0,
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if fake.resolveHook != nil {
		fake.resolveHook(fake)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return append([]schema56PostgresAdminPlaneCrashRecord(nil), fake.records...),
		fake.truth, fake.persistence, fake.resolveErr
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapConstructorRequiresApprovedSourceAndDriver(t *testing.T) {
	t.Parallel()
	transition, _, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
	if candidate, err := newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate(driver, transition); candidate == nil || err != nil {
		t.Fatalf("candidate/error = %#v/%v", candidate, err)
	}
	var nilDriver *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver
	if candidate, err := newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate(nilDriver, transition); candidate != nil ||
		!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
		t.Fatalf("typed nil candidate/error = %#v/%v", candidate, err)
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapApplyAndResolve(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		persistence schema56PostgresAdminPlanePreMarkerBootstrapPersistence
		commit      bool
		outerErr    error
		wantSuccess bool
		wantStage   int
		wantTrace   []string
	}{
		{name: "new committed", persistence: schema56PostgresAdminPlanePreMarkerBootstrapAbsent, commit: true, wantSuccess: true, wantStage: 1, wantTrace: []string{"session", "locks", "audit", "classify", "stage", "verify"}},
		{name: "commit acknowledgement lost", persistence: schema56PostgresAdminPlanePreMarkerBootstrapAbsent, commit: true, outerErr: errors.New("ack lost"), wantSuccess: true, wantStage: 1, wantTrace: []string{"session", "locks", "audit", "classify", "stage", "verify"}},
		{name: "exact existing", persistence: schema56PostgresAdminPlanePreMarkerBootstrapExact, commit: true, wantSuccess: true, wantTrace: []string{"session", "locks", "audit", "classify", "verify"}},
		{name: "rolled back absence", persistence: schema56PostgresAdminPlanePreMarkerBootstrapAbsent, wantStage: 1, wantTrace: []string{"session", "locks", "audit", "classify", "stage", "verify"}},
		{name: "conflict", persistence: schema56PostgresAdminPlanePreMarkerBootstrapConflict, wantTrace: []string{"session", "locks", "audit", "classify"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
			transaction.persistence = test.persistence
			driver.commit = test.commit
			driver.outerErr = test.outerErr
			candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{
				driver: driver, transition: transition,
			}
			record, err := candidate.apply(context.Background())
			if (err == nil) != test.wantSuccess {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
			if test.wantSuccess && (record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
				candidate.state.Load() != schema56PostgresAdminPlanePreMarkerBootstrapExactStopped55) {
				t.Fatalf("record/state = %#v/%d", record, candidate.state.Load())
			}
			transaction.mu.Lock()
			defer transaction.mu.Unlock()
			if transaction.stageCalls != test.wantStage || !equalSchema56BootstrapTrace(transaction.trace, test.wantTrace) {
				t.Fatalf("stage/trace = %d/%v, want %d/%v", transaction.stageCalls, transaction.trace, test.wantStage, test.wantTrace)
			}
		})
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapFaultsFailClosed(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"session", "locks", "audit", "classify", "stage", "verify"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
			transaction.persistence = schema56PostgresAdminPlanePreMarkerBootstrapAbsent
			transaction.failAt = stage
			driver.commit = true
			candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
			if record, err := candidate.apply(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
				!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapCallbackViolationsFailClosed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name           string
		callbackCount  int
		nilTransaction bool
		panicAt        string
		swallowPanic   bool
	}{
		{name: "zero callback", callbackCount: 0},
		{name: "two callbacks", callbackCount: 2},
		{name: "nil transaction", callbackCount: 1, nilTransaction: true},
		{name: "swallowed panic", callbackCount: 1, panicAt: "session", swallowPanic: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
			transaction.persistence = schema56PostgresAdminPlanePreMarkerBootstrapAbsent
			transaction.panicAt = test.panicAt
			driver.callbackCount = test.callbackCount
			driver.nilTransaction = test.nilTransaction
			driver.swallowPanic = test.swallowPanic
			driver.commit = true
			candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
			if record, err := candidate.apply(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
				!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
				t.Fatalf("record/error = %#v/%v", record, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapLateCallbackCannotRun(t *testing.T) {
	t.Parallel()
	transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
	driver.late = true
	driver.lateRelease = make(chan struct{})
	driver.lateDone = make(chan struct{})
	candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
	if record, err := candidate.apply(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
		!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
		t.Fatalf("record/error = %#v/%v", record, err)
	}
	close(driver.lateRelease)
	select {
	case <-driver.lateDone:
	case <-time.After(time.Second):
		t.Fatal("late callback did not finish")
	}
	transaction.mu.Lock()
	defer transaction.mu.Unlock()
	if len(transaction.trace) != 0 {
		t.Fatalf("late callback trace = %v", transaction.trace)
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapOneImmutableAttempt(t *testing.T) {
	t.Parallel()
	transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
	transaction.persistence = schema56PostgresAdminPlanePreMarkerBootstrapAbsent
	driver.commit = true
	candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
	var successes atomic.Int32
	var group sync.WaitGroup
	for index := 0; index < 100; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := candidate.apply(context.Background()); err == nil {
				successes.Add(1)
			}
		}()
	}
	group.Wait()
	driver.mu.Lock()
	defer driver.mu.Unlock()
	if successes.Load() != 1 || driver.applyCalls != 1 {
		t.Fatalf("successes/apply calls = %d/%d", successes.Load(), driver.applyCalls)
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapFreshResolutionTamperFails(t *testing.T) {
	t.Parallel()
	for _, mutate := range []func(*schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver){
		func(value *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) {
			value.resolveErr = errors.New("resolve")
		},
		func(value *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) {
			value.persistence = schema56PostgresAdminPlanePreMarkerBootstrapAbsent
		},
		func(value *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) {
			value.records = append(value.records, value.records[0])
		},
		func(value *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) {
			value.records[0].factsSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver) {
			value.truth.catalogSHA256[0] ^= 0xff
			value.truth.factsSHA256 = schema56PostgresAdminPlaneCrashTruthSHA256(value.truth)
		},
	} {
		transition, transaction, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
		transaction.persistence = schema56PostgresAdminPlanePreMarkerBootstrapAbsent
		driver.commit = true
		driver.resolveHook = mutate
		candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
		if record, err := candidate.apply(context.Background()); record != (schema56PostgresAdminPlaneCrashRecord{}) ||
			!errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
			t.Fatalf("record/error = %#v/%v", record, err)
		}
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	transition, _, driver := schema56PostgresAdminPlanePreMarkerBootstrapFixture(t)
	for _, invalid := range []schema56PostgresAdminPlaneCrashTransition{
		{},
		func() schema56PostgresAdminPlaneCrashTransition {
			value := transition
			value.phase = schema56PostgresAdminPlaneDurableDirty56
			return value
		}(),
		func() schema56PostgresAdminPlaneCrashTransition {
			value := transition
			value.key.manifestSHA256[0] ^= 0xff
			return value
		}(),
	} {
		if schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition(invalid) == nil {
			t.Fatalf("invalid transition accepted %#v", invalid)
		}
	}
	var nilCandidate *schema56PostgresAdminPlanePreMarkerBootstrapCandidate
	if _, err := nilCandidate.apply(context.Background()); !errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
		t.Fatalf("nil candidate error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	candidate := &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{driver: driver, transition: transition}
	if _, err := candidate.apply(cancelled); !errors.Is(err, errSchema56PostgresAdminPlanePreMarkerBootstrap) {
		t.Fatalf("cancelled error = %v", err)
	}
}

func schema56PostgresAdminPlanePreMarkerBootstrapFixture(t *testing.T) (
	schema56PostgresAdminPlaneCrashTransition,
	*schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction,
	*schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver,
) {
	t.Helper()
	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256: stopped.factsSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	transaction := &schema56PostgresAdminPlanePreMarkerBootstrapFakeTransaction{
		truth: truth, persistence: schema56PostgresAdminPlanePreMarkerBootstrapAbsent,
	}
	driver := &schema56PostgresAdminPlanePreMarkerBootstrapFakeDriver{
		transaction: transaction, callbackCount: 1,
		persistence: schema56PostgresAdminPlanePreMarkerBootstrapAbsent,
	}
	return transition, transaction, driver
}

func equalSchema56BootstrapTrace(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
