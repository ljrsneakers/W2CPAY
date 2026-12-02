package migration

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

var errSchema56PostgresAdminPlanePreMarkerCoordinator = errors.New(
	"schema56 PostgreSQL admin-plane pre-marker coordinator refused",
)

type schema56PostgresAdminPlanePreMarkerBootstrapExecutor interface {
	bootstrapStopped55(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternallyLeasedStoppedReceipt,
		schema56PostgresAdminPlaneCrashOwner,
		schema56PostgresAdminPlaneCrashManifest,
	) (schema56PostgresAdminPlaneCrashRecord, error)
}

type schema56PostgresAdminPlanePreMarkerPostgresExecutor struct {
	pinned *schema56PostgresAdminPlaneAuthorityPinnedExecutor
}

type schema56PostgresAdminPlanePreMarkerCoordinator struct {
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	manifest schema56PostgresAdminPlaneCrashManifest
	executor schema56PostgresAdminPlanePreMarkerBootstrapExecutor
	spent    atomic.Bool
}

type schema56PostgresAdminPlanePreMarkerCoordinatorOwnerGate struct {
	mu        sync.Mutex
	attempts  uint32
	inFlight  bool
	closed    bool
	violation bool
	done      chan struct{}
	record    schema56PostgresAdminPlaneCrashRecord
	evidence  schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	err       error
}

type schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot struct {
	attempts  uint32
	inFlight  bool
	violation bool
	record    schema56PostgresAdminPlaneCrashRecord
	evidence  schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	err       error
}

var _ schema56PostgresAdminPlanePreMarkerBootstrapExecutor = (*schema56PostgresAdminPlanePreMarkerPostgresExecutor)(nil)

func newSchema56PostgresAdminPlanePreMarkerCoordinator(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlanePreMarkerCoordinator, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil || schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresExternalAdminPlaneValidateSelector(provider.selector) != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	pinned, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(provider.chain.controlPlane)
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	return &schema56PostgresAdminPlanePreMarkerCoordinator{
		provider: provider,
		manifest: manifest,
		executor: &schema56PostgresAdminPlanePreMarkerPostgresExecutor{pinned: pinned},
	}, nil
}

func (coordinator *schema56PostgresAdminPlanePreMarkerCoordinator) bootstrapStopped55(
	ctx context.Context,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if coordinator == nil || coordinator.provider == nil || coordinator.provider.chain == nil ||
		coordinator.provider.chain.provider != coordinator.provider ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.provider.root) ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.executor) ||
		schema56PostgresAdminPlaneValidateCrashManifest(coordinator.manifest) != nil ||
		ctx == nil || ctx.Err() != nil || !coordinator.spent.CompareAndSwap(false, true) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	var continuationRecord schema56PostgresAdminPlaneCrashRecord
	var continuationStopped schema56PostgresExternallyLeasedStoppedReceipt
	stopped, err := coordinator.provider.changeToStoppedAndThen(
		ctx,
		func(
			continuationContext context.Context,
			selector schema56PostgresExternalAdminPlaneSelector,
			lease schema56PostgresExternalAdminPlaneLeaseEvidence,
			receipt schema56PostgresExternallyLeasedStoppedReceipt,
		) error {
			record, ownerErr := coordinator.bootstrapStopped55UnderLease(
				continuationContext,
				selector,
				lease,
				receipt,
			)
			if ownerErr != nil {
				return errSchema56PostgresAdminPlanePreMarkerCoordinator
			}
			continuationRecord = record
			continuationStopped = receipt
			return nil
		},
	)
	if err != nil || stopped != continuationStopped ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(continuationRecord, coordinator.manifest) != nil ||
		continuationRecord.phase != schema56PostgresAdminPlaneDurableStopped55 ||
		continuationRecord.key.stoppedReceiptSHA256 != stopped.factsSHA256 ||
		continuationRecord.key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(
			coordinator.provider.selector,
		) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	return continuationRecord, nil
}

// bootstrapStopped55UnderLease is the composition seam used by the
// unregistered runner candidate. The caller must already be inside the exact
// external change-lease continuation, allowing the same non-transferable
// lifetime to cover stopped55 bootstrap and the later marker/SQL sequence.
// bootstrapStopped55 remains the standalone one-shot entry point used by the
// pre-marker component tests.
func (coordinator *schema56PostgresAdminPlanePreMarkerCoordinator) bootstrapStopped55UnderLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if coordinator == nil || coordinator.provider == nil ||
		coordinator.provider.chain == nil ||
		coordinator.provider.chain.provider != coordinator.provider ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.provider.root) ||
		ctx == nil || ctx.Err() != nil ||
		selector != coordinator.provider.selector ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	return coordinator.withCrashOwner(ctx, selector, lease, stopped)
}

func (coordinator *schema56PostgresAdminPlanePreMarkerCoordinator) withCrashOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if coordinator == nil || coordinator.provider == nil ||
		selector != coordinator.provider.selector ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	gate := &schema56PostgresAdminPlanePreMarkerCoordinatorOwnerGate{}
	authorityErr := coordinator.provider.root.withExclusiveCrashRecoveryOwner(
		ctx,
		selector,
		stopped.factsSHA256,
		func(
			ownerContext context.Context,
			evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		) error {
			return gate.invoke(
				ownerContext,
				coordinator,
				selector,
				lease,
				stopped,
				evidence,
			)
		},
	)
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.inFlight || snapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector,
			stopped.factsSHA256,
			snapshot.evidence,
		) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(snapshot.record, coordinator.manifest) != nil ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashRecord{},
			fmt.Errorf(
				"%w: authority=%v gate=%v owner=%v",
				errSchema56PostgresAdminPlanePreMarkerCoordinator,
				authorityErr,
				gateErr,
				snapshot.err,
			)
	}
	return snapshot.record, nil
}

func (gate *schema56PostgresAdminPlanePreMarkerCoordinatorOwnerGate) invoke(
	ctx context.Context,
	coordinator *schema56PostgresAdminPlanePreMarkerCoordinator,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	gate.inFlight = true
	gate.mu.Unlock()
	var panicValue any
	defer func() {
		if recovered := recover(); recovered != nil {
			panicValue = recovered
			resultErr = errSchema56PostgresAdminPlanePreMarkerCoordinator
		}
		gate.mu.Lock()
		if panicValue != nil {
			gate.violation = true
		}
		gate.err = resultErr
		gate.evidence = evidence
		gate.inFlight = false
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	if ctx == nil || ctx.Err() != nil || coordinator == nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector,
			stopped.factsSHA256,
			evidence,
		) != nil || !lease.lifetime.isOpen() {
		return errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256:       evidence.selectorSHA256,
		ownerID:              evidence.ownerID,
		epoch:                evidence.epoch,
		externalAuthoritySHA: evidence.externalAuthoritySHA,
		admissionClosed:      evidence.admissionClosed,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	record, err := coordinator.executor.bootstrapStopped55(
		ctx,
		selector,
		lease,
		stopped,
		owner,
		coordinator.manifest,
	)
	if err != nil || schema56PostgresAdminPlaneValidateCrashRecord(record, coordinator.manifest) != nil ||
		!lease.lifetime.isOpen() {
		return fmt.Errorf("%w: executor=%v", errSchema56PostgresAdminPlanePreMarkerCoordinator, err)
	}
	gate.mu.Lock()
	gate.record = record
	gate.mu.Unlock()
	return nil
}

func (gate *schema56PostgresAdminPlanePreMarkerCoordinatorOwnerGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot, error) {
	if gate == nil || ctx == nil {
		return schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	gate.mu.Lock()
	gate.closed = true
	if !gate.inFlight {
		snapshot := gate.snapshotLocked()
		gate.mu.Unlock()
		return snapshot, nil
	}
	gate.done = make(chan struct{})
	done := gate.done
	gate.mu.Unlock()
	waitContext, cancel := context.WithTimeout(
		context.WithoutCancel(ctx),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	select {
	case <-done:
	case <-waitContext.Done():
		return schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresAdminPlanePreMarkerCoordinatorOwnerGate) snapshotLocked() schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot {
	return schema56PostgresAdminPlanePreMarkerCoordinatorOwnerSnapshot{
		attempts: gate.attempts, inFlight: gate.inFlight, violation: gate.violation,
		record: gate.record, evidence: gate.evidence, err: gate.err,
	}
}

func (executor *schema56PostgresAdminPlanePreMarkerPostgresExecutor) bootstrapStopped55(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
	owner schema56PostgresAdminPlaneCrashOwner,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if executor == nil || executor.pinned == nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		!lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePreMarkerCoordinator
	}
	driver, err := newSchema56PostgresAdminPlanePreMarkerBootstrapPostgresDriver(
		executor.pinned,
		selector,
		lease,
		stopped,
		manifest,
	)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			fmt.Errorf("%w: driver=%v", errSchema56PostgresAdminPlanePreMarkerCoordinator, err)
	}
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	candidate, err := newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate(driver, transition)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			fmt.Errorf("%w: candidate=%v", errSchema56PostgresAdminPlanePreMarkerCoordinator, err)
	}
	record, err := candidate.apply(ctx)
	if err != nil || !lease.lifetime.isOpen() {
		return schema56PostgresAdminPlaneCrashRecord{},
			fmt.Errorf("%w: bootstrap=%v", errSchema56PostgresAdminPlanePreMarkerCoordinator, err)
	}
	return record, nil
}
