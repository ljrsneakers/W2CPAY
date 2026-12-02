package migration

import (
	"context"
	"errors"
	"sync"
	"time"
)

var errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator = errors.New(
	"schema56 PostgreSQL process-death SQL action coordinator refused",
)

// The executor is intentionally separate and package-private. A coordinator
// grants it no database handle, SQL text, marker writer or re-admission power.
// Concrete mutation implementations require their own fixed authority.
type schema56PostgresAdminPlaneProcessDeathSQLActionExecutor interface {
	executeAuthorizedProcessDeathSQLAction(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresAdminPlaneCrashManifest,
		schema56PostgresAdminPlaneProcessDeathObservation,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
		*schema56PostgresAdminPlaneCrashOwnerScope,
	) error
}

type schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator struct {
	recovery  *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate
	authority schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAuthority
	executor  schema56PostgresAdminPlaneProcessDeathSQLActionExecutor
}

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationGate struct {
	mu          sync.Mutex
	attempts    uint32
	inFlight    bool
	closed      bool
	violation   bool
	done        chan struct{}
	evidence    schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

type schema56PostgresAdminPlaneProcessDeathSQLActionOwnerGate struct {
	mu          sync.Mutex
	attempts    uint32
	inFlight    bool
	closed      bool
	violation   bool
	done        chan struct{}
	evidence    schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

type schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot struct {
	attempts    uint32
	inFlight    bool
	violation   bool
	evidence    schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence
	owner       schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

func newSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator(
	recovery *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate,
	authority schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAuthority,
	executor schema56PostgresAdminPlaneProcessDeathSQLActionExecutor,
) (*schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator, error) {
	if recovery == nil || schema56PostgresExternalAdminPlaneNilInterface(recovery.root) ||
		schema56PostgresExternalAdminPlaneNilInterface(recovery.source) ||
		schema56PostgresExternalAdminPlaneValidateSelector(recovery.selector) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(recovery.manifest) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(authority) ||
		schema56PostgresExternalAdminPlaneNilInterface(executor) {
		return nil, errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	return &schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator{
		recovery: recovery, authority: authority, executor: executor,
	}, nil
}

func (coordinator *schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator) execute(
	ctx context.Context,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
) error {
	if coordinator == nil || coordinator.recovery == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.authority) ||
		schema56PostgresExternalAdminPlaneNilInterface(coordinator.executor) ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequestShape(request, time.Now()) != nil ||
		request.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(coordinator.recovery.selector) ||
		request.manifestSHA256 != coordinator.recovery.manifest.factsSHA256 {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	gate := &schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationGate{}
	var authorityErr error
	func() {
		defer func() {
			if recover() != nil {
				authorityErr = errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
			}
		}()
		authorityErr = coordinator.authority.withAuthorizedProcessDeathSQLAction(
			ctx, request,
			func(
				authorizedContext context.Context,
				evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
			) error {
				return gate.invoke(authorizedContext, coordinator, request, evidence)
			},
		)
	}()
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.inFlight || snapshot.violation ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
			request, snapshot.evidence, time.Now(),
		) != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	observation, executionErr := coordinator.executeUnderFreshOwner(ctx, request, snapshot.evidence)
	if executionErr != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(
			observation, coordinator.recovery.manifest,
		) != nil ||
		observation.currentOwner.externalAuthoritySHA != snapshot.evidence.externalAuthoritySHA {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	return nil
}

func (gate *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationGate) invoke(
	ctx context.Context,
	coordinator *schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	gate.inFlight = true
	gate.mu.Unlock()
	defer func() {
		if recover() != nil {
			resultErr = errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
			gate.mu.Lock()
			gate.violation = true
			gate.mu.Unlock()
		}
		gate.mu.Lock()
		gate.evidence, gate.err = evidence, resultErr
		gate.inFlight = false
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
	}()
	if ctx == nil || ctx.Err() != nil || coordinator == nil ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
			request, evidence, time.Now(),
		) != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	return nil
}

func (coordinator *schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator) executeUnderFreshOwner(
	ctx context.Context,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	authorization schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	gate := &schema56PostgresAdminPlaneProcessDeathSQLActionOwnerGate{}
	var authorityErr error
	func() {
		defer func() {
			if recover() != nil {
				authorityErr = errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
			}
		}()
		authorityErr = coordinator.recovery.root.withExclusiveCrashRecoveryOwner(
			ctx, coordinator.recovery.selector, request.stoppedReceiptSHA256,
			func(
				ownerContext context.Context,
				evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
			) error {
				return gate.invoke(ownerContext, coordinator, request, authorization, evidence)
			},
		)
	}()
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.inFlight || snapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			coordinator.recovery.selector, request.stoppedReceiptSHA256, snapshot.owner,
		) != nil || snapshot.owner.externalAuthoritySHA != authorization.externalAuthoritySHA ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(
			snapshot.observation, coordinator.recovery.manifest,
		) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	return snapshot.observation, nil
}

func (gate *schema56PostgresAdminPlaneProcessDeathSQLActionOwnerGate) invoke(
	ctx context.Context,
	coordinator *schema56PostgresAdminPlaneProcessDeathSQLActionCoordinator,
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	authorization schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	gate.inFlight = true
	gate.mu.Unlock()
	var observation schema56PostgresAdminPlaneProcessDeathObservation
	defer func() {
		if recover() != nil {
			resultErr = errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
			gate.mu.Lock()
			gate.violation = true
			gate.mu.Unlock()
		}
		gate.mu.Lock()
		gate.evidence, gate.observation, gate.err = evidence, observation, resultErr
		gate.inFlight = false
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
	}()
	if ctx == nil || ctx.Err() != nil || coordinator == nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			coordinator.recovery.selector, request.stoppedReceiptSHA256, evidence,
		) != nil || evidence.externalAuthoritySHA != authorization.externalAuthoritySHA {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256: evidence.selectorSHA256, ownerID: evidence.ownerID,
		epoch: evidence.epoch, externalAuthoritySHA: evidence.externalAuthoritySHA,
		admissionClosed: evidence.admissionClosed,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       evidence.selectorSHA256,
		stoppedReceiptSHA256: request.stoppedReceiptSHA256,
		manifestSHA256:       coordinator.recovery.manifest.factsSHA256,
	}
	snapshot, err := coordinator.recovery.source.readProcessDeathState(ctx, key, owner)
	if err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	observation, err = schema56PostgresAdminPlaneProcessDeathObservationFromSnapshot(
		key, owner, snapshot, coordinator.recovery.manifest,
	)
	if err != nil ||
		schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation) != request.observationSHA256 {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	action, err := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation)
	if err != nil || action != request.action || action != authorization.action {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	scope, err := newSchema56PostgresAdminPlaneCrashOwnerScope(owner)
	if err != nil {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
	}
	defer scope.close()
	return coordinator.executor.executeAuthorizedProcessDeathSQLAction(
		ctx, coordinator.recovery.selector, coordinator.recovery.manifest, observation, authorization,
		scope,
	)
}

func (gate *schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot, error) {
	gate.mu.Lock()
	gate.closed = true
	if gate.inFlight {
		gate.done = make(chan struct{})
	}
	done := gate.done
	gate.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot{},
				errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
		}
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot{
		attempts: gate.attempts, inFlight: gate.inFlight, violation: gate.violation,
		evidence: gate.evidence, observation: gate.observation, err: gate.err,
	}, nil
}

func (gate *schema56PostgresAdminPlaneProcessDeathSQLActionOwnerGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot, error) {
	gate.mu.Lock()
	gate.closed = true
	if gate.inFlight {
		gate.done = make(chan struct{})
	}
	done := gate.done
	gate.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot{},
				errSchema56PostgresAdminPlaneProcessDeathSQLActionCoordinator
		}
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return schema56PostgresAdminPlaneProcessDeathSQLActionGateSnapshot{
		attempts: gate.attempts, inFlight: gate.inFlight, violation: gate.violation,
		owner: gate.evidence, observation: gate.observation, err: gate.err,
	}, nil
}
