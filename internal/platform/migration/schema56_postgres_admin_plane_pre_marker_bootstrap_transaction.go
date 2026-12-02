package migration

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresAdminPlanePreMarkerBootstrap = errors.New(
	"schema56 PostgreSQL admin-plane pre-marker bootstrap is unresolved",
)

type schema56PostgresAdminPlanePreMarkerBootstrapPersistence uint8

const (
	schema56PostgresAdminPlanePreMarkerBootstrapAbsent schema56PostgresAdminPlanePreMarkerBootstrapPersistence = iota + 1
	schema56PostgresAdminPlanePreMarkerBootstrapExact
	schema56PostgresAdminPlanePreMarkerBootstrapConflict
)

type schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability struct {
	state *schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState
}

type schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState struct {
	transitionSHA256 [32]byte
}

// The transaction implementation must use one already-pinned C1 physical
// connection and one REPEATABLE READ, read-write transaction. Every method is
// synchronous and receives the same opaque transaction capability. No method
// may open a connection, commit, retry, or retain the capability.
type schema56PostgresAdminPlanePreMarkerBootstrapTransaction interface {
	validateSessionAndClean55(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		schema56PostgresAdminPlaneCrashTransition,
	) error
	lockCompleteSchema55(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	) error
	auditCompleteSchema55(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		schema56PostgresAdminPlaneCrashTransition,
	) (schema56PostgresAdminPlaneCrashLiveTruth, error)
	classifyBootstrapPersistence(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		schema56PostgresAdminPlaneCrashRecord,
	) (schema56PostgresAdminPlanePreMarkerBootstrapPersistence, error)
	stageExactBootstrapAndStopped55(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		schema56PostgresAdminPlaneCrashRecord,
	) error
	verifyExactBootstrapAndStopped55(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		schema56PostgresAdminPlaneCrashRecord,
	) error
}

// The driver owns the transaction begin/commit/rollback boundary. callback is
// synchronous, exactly once, non-concurrent and never retried. A nil return is
// not commit evidence and a non-nil return is not rollback evidence. The fresh
// resolver must use a new current-primary transaction after the apply attempt.
type schema56PostgresAdminPlanePreMarkerBootstrapDriver interface {
	withAtomicPreMarkerBootstrap(
		context.Context,
		schema56PostgresAdminPlaneCrashTransition,
		func(schema56PostgresAdminPlanePreMarkerBootstrapTransaction) error,
	) error
	resolveFreshPreMarkerBootstrap(
		context.Context,
		schema56PostgresAdminPlaneCrashKey,
		schema56PostgresAdminPlaneCrashOwner,
	) (
		[]schema56PostgresAdminPlaneCrashRecord,
		schema56PostgresAdminPlaneCrashLiveTruth,
		schema56PostgresAdminPlanePreMarkerBootstrapPersistence,
		error,
	)
}

type schema56PostgresAdminPlanePreMarkerBootstrapCandidate struct {
	driver     schema56PostgresAdminPlanePreMarkerBootstrapDriver
	transition schema56PostgresAdminPlaneCrashTransition
	attempted  atomic.Bool
	state      atomic.Uint32
}

const (
	schema56PostgresAdminPlanePreMarkerBootstrapUnobserved uint32 = iota
	schema56PostgresAdminPlanePreMarkerBootstrapApplying
	schema56PostgresAdminPlanePreMarkerBootstrapResolving
	schema56PostgresAdminPlanePreMarkerBootstrapExactStopped55
)

// The normal constructor deliberately remains unavailable while the complete
// compiled Schema55 audit and persistence placement are absent. Tests build a
// package-private value directly to exercise the protocol without creating a
// production adapter, relation, descriptor or migration.
func newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate(
	driver schema56PostgresAdminPlanePreMarkerBootstrapDriver,
	transition schema56PostgresAdminPlaneCrashTransition,
) (*schema56PostgresAdminPlanePreMarkerBootstrapCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(driver) ||
		schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition(transition) != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming(); err != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return &schema56PostgresAdminPlanePreMarkerBootstrapCandidate{
		driver: driver, transition: transition,
	}, nil
}

func (candidate *schema56PostgresAdminPlanePreMarkerBootstrapCandidate) apply(
	ctx context.Context,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(candidate.driver) ||
		schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition(candidate.transition) != nil ||
		!candidate.attempted.CompareAndSwap(false, true) ||
		!candidate.state.CompareAndSwap(
			schema56PostgresAdminPlanePreMarkerBootstrapUnobserved,
			schema56PostgresAdminPlanePreMarkerBootstrapApplying,
		) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}

	gate := newSchema56PostgresAdminPlanePreMarkerBootstrapCallbackGate()
	atomicErr := candidate.driver.withAtomicPreMarkerBootstrap(
		ctx,
		candidate.transition,
		func(transaction schema56PostgresAdminPlanePreMarkerBootstrapTransaction) error {
			return gate.invoke(ctx, transaction, candidate.transition)
		},
	)
	waitCtx, waitCancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	gateSnapshot, gateErr := gate.closeAndWait(waitCtx)
	waitCancel()
	candidate.state.Store(schema56PostgresAdminPlanePreMarkerBootstrapResolving)
	if gateErr != nil || !gateSnapshot.exact() {
		return schema56PostgresAdminPlaneCrashRecord{},
			fmt.Errorf(
				"%w: atomic=%v callback=%v",
				errSchema56PostgresAdminPlanePreMarkerBootstrap,
				atomicErr,
				gateSnapshot.callbackErr,
			)
	}

	resolveCtx, resolveCancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer resolveCancel()
	records, truth, persistence, err := candidate.driver.resolveFreshPreMarkerBootstrap(
		resolveCtx,
		candidate.transition.key,
		candidate.transition.owner,
	)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact ||
		len(records) != 1 ||
		schema56PostgresAdminPlaneValidateCrashChain(records, candidate.transition.manifest) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	record := records[0]
	if record.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		record.key != candidate.transition.key || record.owner != candidate.transition.owner ||
		record.priorRecordSHA256 != ([32]byte{}) ||
		schema56PostgresAdminPlaneValidateCrashTruth(record, truth) != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	candidate.state.Store(schema56PostgresAdminPlanePreMarkerBootstrapExactStopped55)
	return record, nil
}

func schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition(
	transition schema56PostgresAdminPlaneCrashTransition,
) error {
	if transition.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		transition.prior != (schema56PostgresAdminPlaneCrashRecord{}) ||
		schema56PostgresAdminPlaneValidateCrashManifest(transition.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(transition.key) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(transition.owner) != nil ||
		transition.key.manifestSHA256 != transition.manifest.factsSHA256 ||
		transition.owner.selectorSHA256 != transition.key.selectorSHA256 {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	return nil
}

type schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate struct {
	mu          sync.Mutex
	open        bool
	attempts    uint32
	inFlight    bool
	completed   bool
	violation   bool
	callbackErr error
	done        chan struct{}
	doneOnce    sync.Once
}

type schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot struct {
	attempts    uint32
	inFlight    bool
	completed   bool
	violation   bool
	callbackErr error
}

func newSchema56PostgresAdminPlanePreMarkerBootstrapCallbackGate() *schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate {
	return &schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate{
		open: true,
		done: make(chan struct{}),
	}
}

func (gate *schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate) invoke(
	ctx context.Context,
	transaction schema56PostgresAdminPlanePreMarkerBootstrapTransaction,
	transition schema56PostgresAdminPlaneCrashTransition,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	gate.mu.Lock()
	gate.attempts++
	if !gate.open || gate.attempts != 1 || gate.inFlight ||
		ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	gate.inFlight = true
	gate.mu.Unlock()

	defer func() {
		panicValue := recover()
		gate.mu.Lock()
		if panicValue != nil {
			gate.violation = true
			resultErr = errSchema56PostgresAdminPlanePreMarkerBootstrap
		}
		gate.callbackErr = resultErr
		gate.inFlight = false
		gate.completed = true
		gate.doneOnce.Do(func() { close(gate.done) })
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()

	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: transition.key.manifestSHA256,
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: capabilityState,
	}
	if err := transaction.validateSessionAndClean55(ctx, capability, transition); err != nil {
		return fmt.Errorf("%w: validate-session-clean55", err)
	}
	if err := transaction.lockCompleteSchema55(ctx, capability); err != nil {
		return fmt.Errorf("%w: lock-schema55", err)
	}
	truth, err := transaction.auditCompleteSchema55(ctx, capability, transition)
	if err != nil {
		return fmt.Errorf("%w: consume-pre-role-audit", err)
	}
	record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		return fmt.Errorf("%w: classify-persistence", err)
	}
	persistence, err := transaction.classifyBootstrapPersistence(ctx, capability, record)
	if err != nil {
		return err
	}
	switch persistence {
	case schema56PostgresAdminPlanePreMarkerBootstrapAbsent:
		if err := transaction.stageExactBootstrapAndStopped55(ctx, capability, record); err != nil {
			return fmt.Errorf("%w: stage-stopped55", err)
		}
	case schema56PostgresAdminPlanePreMarkerBootstrapExact:
	case schema56PostgresAdminPlanePreMarkerBootstrapConflict:
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	default:
		return errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	if err := transaction.verifyExactBootstrapAndStopped55(ctx, capability, record); err != nil {
		return fmt.Errorf("%w: verify-stopped55", err)
	}
	return nil
}

func (gate *schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot, error) {
	if gate == nil || ctx == nil {
		return schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	gate.mu.Lock()
	gate.open = false
	if !gate.inFlight {
		snapshot := gate.snapshotLocked()
		gate.mu.Unlock()
		return snapshot, nil
	}
	done := gate.done
	gate.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot{},
			errSchema56PostgresAdminPlanePreMarkerBootstrap
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresAdminPlanePreMarkerBootstrapCallbackGate) snapshotLocked() schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot {
	return schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot{
		attempts: gate.attempts, inFlight: gate.inFlight, completed: gate.completed,
		violation: gate.violation, callbackErr: gate.callbackErr,
	}
}

func (snapshot schema56PostgresAdminPlanePreMarkerBootstrapCallbackSnapshot) exact() bool {
	return snapshot.attempts == 1 && !snapshot.inFlight && snapshot.completed &&
		!snapshot.violation && snapshot.callbackErr == nil
}
