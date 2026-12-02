package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync"
)

var errSchema56PostgresAdminPlanePostMarkerCoordinator = errors.New(
	"schema56 PostgreSQL admin-plane post-marker coordinator refused",
)

type schema56PostgresAdminPlaneCommittedPhaseExecutor interface {
	persistCommittedPhase(
		context.Context,
		schema56PostgresAdminPlaneCrashRecord,
		schema56PostgresAdminPlaneCrashOwner,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneDurablePhase,
	) (schema56PostgresAdminPlaneCrashRecord, error)
}

type schema56PostgresAdminPlaneCommittedPhasePostgresExecutor struct {
	pinned  *schema56PostgresAdminPlaneAuthorityPinnedExecutor
	auditor schema56PostgresAdminPlaneCrashPhaseAuditor
}

type schema56PostgresAdminPlanePostMarkerCoordinator struct {
	provider *schema56PostgresExternalAdminPlaneProviderCandidate
	manifest schema56PostgresAdminPlaneCrashManifest
	executor schema56PostgresAdminPlaneCommittedPhaseExecutor
}

type schema56PostgresAdminPlanePostMarkerCoordinatorGate struct {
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

type schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot struct {
	attempts  uint32
	inFlight  bool
	violation bool
	record    schema56PostgresAdminPlaneCrashRecord
	evidence  schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	err       error
}

var _ schema56PostgresAdminPlaneCommittedPhaseExecutor = (*schema56PostgresAdminPlaneCommittedPhasePostgresExecutor)(nil)

func newSchema56PostgresAdminPlanePostMarkerCoordinator(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
) (*schema56PostgresAdminPlanePostMarkerCoordinator, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresExternalAdminPlaneValidateSelector(provider.selector) != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	auditor, err := newSchema56PostgresAdminPlaneTargetPhaseAuditor(manifest, provider)
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return newSchema56PostgresAdminPlanePostMarkerCoordinatorWithAuditor(
		provider, manifest, auditor,
	)
}

func newSchema56PostgresAdminPlanePostMarkerCoordinatorUnderLease(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	stopped schema56PostgresExternallyLeasedStoppedReceipt,
) (*schema56PostgresAdminPlanePostMarkerCoordinator, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(provider.selector, lease) != nil ||
		schema56PostgresExternalAdminPlaneValidateStoppedReceipt(stopped) != nil ||
		!lease.lifetime.isOpen() {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	auditor, err := newSchema56PostgresAdminPlaneCommittedPhaseAuditor(
		provider, manifest, lease, stopped,
	)
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return newSchema56PostgresAdminPlanePostMarkerCoordinatorWithAuditor(
		provider, manifest, auditor,
	)
}

func newSchema56PostgresAdminPlanePostMarkerCoordinatorWithAuditor(
	provider *schema56PostgresExternalAdminPlaneProviderCandidate,
	manifest schema56PostgresAdminPlaneCrashManifest,
	auditor schema56PostgresAdminPlaneCrashPhaseAuditor,
) (*schema56PostgresAdminPlanePostMarkerCoordinator, error) {
	if provider == nil || provider.chain == nil || provider.chain.provider != provider ||
		provider.chain.controlPlane == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(provider.root) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(auditor) {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	pinned, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(provider.chain.controlPlane)
	if err != nil {
		return nil, errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return &schema56PostgresAdminPlanePostMarkerCoordinator{
		provider: provider,
		manifest: manifest,
		executor: &schema56PostgresAdminPlaneCommittedPhasePostgresExecutor{
			pinned: pinned, auditor: auditor,
		},
	}, nil
}

func (coordinator *schema56PostgresAdminPlanePostMarkerCoordinator) persistDirty56(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	return coordinator.persistCommittedMarker(
		ctx,
		prior,
		schema56PostgresAdminPlaneDurableDirty56,
	)
}

func (coordinator *schema56PostgresAdminPlanePostMarkerCoordinator) persistClean56(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	return coordinator.persistCommittedMarker(
		ctx,
		prior,
		schema56PostgresAdminPlaneDurableClean56,
	)
}

func (coordinator *schema56PostgresAdminPlanePostMarkerCoordinator) verifyTarget56BeforeClean(
	ctx context.Context,
	record schema56PostgresAdminPlaneCrashRecord,
) error {
	if coordinator == nil || coordinator.provider == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(record, coordinator.manifest) != nil ||
		record.phase != schema56PostgresAdminPlaneDurableDirty56 {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	executor, ok := coordinator.executor.(*schema56PostgresAdminPlaneCommittedPhasePostgresExecutor)
	if !ok || executor == nil || executor.pinned == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.auditor) {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	target, ok := executor.auditor.(*schema56PostgresAdminPlaneCommittedPhaseAuditor)
	if !ok || target == nil || schema56PostgresExternalAdminPlaneNilInterface(target.target) {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	var (
		attempts uint32
		result   schema56PostgresAdminPlaneCrashPhaseObservation
	)
	err := coordinator.provider.root.withExclusiveCrashRecoveryOwner(
		ctx,
		coordinator.provider.selector,
		record.key.stoppedReceiptSHA256,
		func(
			ownerContext context.Context,
			evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		) error {
			attempts++
			if attempts != 1 || ownerContext == nil || ownerContext.Err() != nil ||
				schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
					coordinator.provider.selector,
					record.key.stoppedReceiptSHA256,
					evidence,
				) != nil {
				return errSchema56PostgresAdminPlanePostMarkerCoordinator
			}
			owner := schema56PostgresAdminPlaneCrashOwner{
				selectorSHA256: evidence.selectorSHA256, ownerID: evidence.ownerID,
				epoch: evidence.epoch, externalAuthoritySHA: evidence.externalAuthoritySHA,
				admissionClosed: evidence.admissionClosed,
			}
			owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
			scope, scopeErr := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
			if scopeErr != nil {
				return errSchema56PostgresAdminPlanePostMarkerCoordinator
			}
			defer scope.close()
			store, storeErr := newSchema56PostgresAdminPlaneCrashPhasePostgresStore(
				executor.pinned, coordinator.manifest, target.target, scope,
			)
			if storeErr != nil {
				return errSchema56PostgresAdminPlanePostMarkerCoordinator
			}
			return store.withTransaction(ownerContext, true, func(transaction *sql.Tx) error {
				var auditErr error
				result, auditErr = target.target.auditCrashPhase(
					ownerContext, transaction, record.key,
					schema56PostgresAdminPlaneDurableDirty56,
				)
				return auditErr
			})
		},
	)
	if err != nil || attempts != 1 ||
		result.stopStateSHA256 == ([sha256.Size]byte{}) ||
		result.authorizationSHA256 == ([sha256.Size]byte{}) ||
		result.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		result.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		result.catalogSHA256 == ([sha256.Size]byte{}) ||
		result.businessSHA256 == ([sha256.Size]byte{}) {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return nil
}

func (coordinator *schema56PostgresAdminPlanePostMarkerCoordinator) persistCommittedMarker(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if coordinator == nil || coordinator.provider == nil ||
		coordinator.provider.chain == nil ||
		coordinator.provider.chain.provider != coordinator.provider ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.provider.root) ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.executor) ||
		ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(coordinator.manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(prior, coordinator.manifest) != nil ||
		prior.key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(
			coordinator.provider.selector,
		) || !schema56PostgresAdminPlaneCrashPhaseFollows(prior.phase, phase) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	gate := &schema56PostgresAdminPlanePostMarkerCoordinatorGate{}
	var authorityErr error
	func() {
		defer func() {
			if recover() != nil {
				authorityErr = errSchema56PostgresAdminPlanePostMarkerCoordinator
			}
		}()
		authorityErr = coordinator.provider.root.withExclusiveCrashRecoveryOwner(
			ctx,
			coordinator.provider.selector,
			prior.key.stoppedReceiptSHA256,
			func(
				ownerContext context.Context,
				evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
			) error {
				return gate.invoke(ownerContext, coordinator, prior, phase, evidence)
			},
		)
	}()
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.inFlight || snapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			coordinator.provider.selector,
			prior.key.stoppedReceiptSHA256,
			snapshot.evidence,
		) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(snapshot.record, coordinator.manifest) != nil ||
		snapshot.record.key != prior.key || snapshot.record.phase != phase ||
		snapshot.record.priorRecordSHA256 != prior.factsSHA256 {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return snapshot.record, nil
}

func (gate *schema56PostgresAdminPlanePostMarkerCoordinatorGate) invoke(
	ctx context.Context,
	coordinator *schema56PostgresAdminPlanePostMarkerCoordinator,
	prior schema56PostgresAdminPlaneCrashRecord,
	phase schema56PostgresAdminPlaneDurablePhase,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	gate.inFlight = true
	gate.mu.Unlock()
	var (
		resultRecord schema56PostgresAdminPlaneCrashRecord
		panicValue   any
	)
	defer func() {
		if recovered := recover(); recovered != nil {
			panicValue = recovered
			resultErr = errSchema56PostgresAdminPlanePostMarkerCoordinator
		}
		gate.mu.Lock()
		if panicValue != nil {
			gate.violation = true
		}
		gate.record = resultRecord
		gate.evidence = evidence
		gate.err = resultErr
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
			coordinator.provider.selector,
			prior.key.stoppedReceiptSHA256,
			evidence,
		) != nil {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256:       evidence.selectorSHA256,
		ownerID:              evidence.ownerID,
		epoch:                evidence.epoch,
		externalAuthoritySHA: evidence.externalAuthoritySHA,
		admissionClosed:      evidence.admissionClosed,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	resultRecord, resultErr = coordinator.executor.persistCommittedPhase(
		ctx,
		prior,
		owner,
		coordinator.manifest,
		phase,
	)
	if resultErr != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(resultRecord, coordinator.manifest) != nil ||
		resultRecord.key != prior.key || resultRecord.phase != phase ||
		resultRecord.priorRecordSHA256 != prior.factsSHA256 {
		return errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	return nil
}

func (gate *schema56PostgresAdminPlanePostMarkerCoordinatorGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot, error) {
	if gate == nil || ctx == nil {
		return schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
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
		return schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresAdminPlanePostMarkerCoordinatorGate) snapshotLocked() schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot {
	return schema56PostgresAdminPlanePostMarkerCoordinatorSnapshot{
		attempts: gate.attempts, inFlight: gate.inFlight, violation: gate.violation,
		record: gate.record, evidence: gate.evidence, err: gate.err,
	}
}

func (executor *schema56PostgresAdminPlaneCommittedPhasePostgresExecutor) persistCommittedPhase(
	ctx context.Context,
	prior schema56PostgresAdminPlaneCrashRecord,
	owner schema56PostgresAdminPlaneCrashOwner,
	manifest schema56PostgresAdminPlaneCrashManifest,
	phase schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	if executor == nil || executor.pinned == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.auditor) ||
		ctx == nil || ctx.Err() != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(prior, manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		!schema56PostgresAdminPlaneCrashPhaseFollows(prior.phase, phase) {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	scope, err := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	defer scope.close()
	store, err := newSchema56PostgresAdminPlaneCrashPhasePostgresStore(
		executor.pinned,
		manifest,
		executor.auditor,
		scope,
	)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	recovery, err := newSchema56PostgresAdminPlaneCrashRecoveryCandidate(store, manifest)
	if err != nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
	switch phase {
	case schema56PostgresAdminPlaneDurableDirty56:
		return recovery.persistDirty56(ctx, prior, owner)
	case schema56PostgresAdminPlaneDurableClean56:
		return recovery.persistClean56(ctx, prior, owner)
	default:
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlanePostMarkerCoordinator
	}
}

func schema56PostgresAdminPlaneCrashPhaseFollows(
	prior schema56PostgresAdminPlaneDurablePhase,
	next schema56PostgresAdminPlaneDurablePhase,
) bool {
	return (prior == schema56PostgresAdminPlaneDurableStopped55 &&
		next == schema56PostgresAdminPlaneDurableDirty56) ||
		(prior == schema56PostgresAdminPlaneDurableDirty56 &&
			next == schema56PostgresAdminPlaneDurableClean56)
}
