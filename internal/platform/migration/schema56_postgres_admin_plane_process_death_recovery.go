package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"sync"
	"time"
)

var errSchema56PostgresAdminPlaneProcessDeathRecovery = errors.New(
	"schema56 PostgreSQL admin-plane process-death recovery is unresolved",
)

// A process-death observation is deliberately a hold disposition, not a
// migration/resume capability. In particular, clean56 still means stopped at
// a clean marker; it never authorizes principal admission, writers or
// database re-admission.
type schema56PostgresAdminPlaneProcessDeathHold uint8

const (
	schema56PostgresAdminPlaneProcessDeathHoldStopped55 schema56PostgresAdminPlaneProcessDeathHold = iota + 1
	schema56PostgresAdminPlaneProcessDeathHoldDirty56
	schema56PostgresAdminPlaneProcessDeathHoldClean56
)

type schema56PostgresAdminPlaneProcessDeathObservation struct {
	key                       schema56PostgresAdminPlaneCrashKey
	hold                      schema56PostgresAdminPlaneProcessDeathHold
	phase                     schema56PostgresAdminPlaneDurablePhase
	markerVersion             uint
	markerDirty               bool
	latestRecord              schema56PostgresAdminPlaneCrashRecord
	currentOwner              schema56PostgresAdminPlaneCrashOwner
	chainLength               uint8
	admissionClosed           bool
	targetSQLState            schema56PostgresAdminPlaneProcessDeathTargetSQLState
	recoveryHold              schema56PostgresAdminPlaneProcessDeathSQLRecoveryHold
	targetCatalogSHA256       [sha256.Size]byte
	targetAuthorizationSHA256 [sha256.Size]byte
	targetBusinessSHA256      [sha256.Size]byte
}

type schema56PostgresAdminPlaneProcessDeathReadSnapshot struct {
	records                   []schema56PostgresAdminPlaneCrashRecord
	markerVersion             uint
	markerDirty               bool
	targetSQLState            schema56PostgresAdminPlaneProcessDeathTargetSQLState
	targetCatalogSHA256       [sha256.Size]byte
	targetAuthorizationSHA256 [sha256.Size]byte
	targetBusinessSHA256      [sha256.Size]byte
}

// The source must perform only fresh reads. The caller invokes it only inside
// the external root's callback-scoped exclusive crash-owner epoch.
type schema56PostgresAdminPlaneProcessDeathSource interface {
	readProcessDeathState(
		context.Context,
		schema56PostgresAdminPlaneCrashKey,
		schema56PostgresAdminPlaneCrashOwner,
	) (schema56PostgresAdminPlaneProcessDeathReadSnapshot, error)
}

// This destructive extension is intentionally separate from the observation
// source and from change-lease termination. Implementations may act only while
// the exact crash-owner callback is live.
type schema56PostgresAdminPlaneProcessDeathControlSessionTerminator interface {
	terminateExactCrashControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
		[]postgresControlSessionIdentity,
	) error
}

// This package-private candidate reconstructs only the identity needed to
// read one already-stopped generation. The stopped-receipt digest is accepted
// only when the same external root grants the exclusive current owner for it.
// A future operator API must independently authorize that request; this type
// is intentionally not registered in the migration runtime or CLI.
type schema56PostgresAdminPlaneProcessDeathRecoveryCandidate struct {
	selector schema56PostgresExternalAdminPlaneSelector
	root     schema56PostgresExternalAdminPlaneRoot
	manifest schema56PostgresAdminPlaneCrashManifest
	source   schema56PostgresAdminPlaneProcessDeathSource
}

func newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	root schema56PostgresExternalAdminPlaneRoot,
	manifest schema56PostgresAdminPlaneCrashManifest,
	source schema56PostgresAdminPlaneProcessDeathSource,
) (*schema56PostgresAdminPlaneProcessDeathRecoveryCandidate, error) {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(root) ||
		reflect.ValueOf(root).Kind() != reflect.Pointer ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(source) {
		return nil, errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	if authority, ok := root.(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority); !ok || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return nil, errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return &schema56PostgresAdminPlaneProcessDeathRecoveryCandidate{
		selector: selector, root: root, manifest: manifest, source: source,
	}, nil
}

func (candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate) observeStoppedGeneration(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if request.terminateControlSessions {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return candidate.runStoppedGeneration(ctx, request, false)
}

func (candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate) takeOverStoppedGeneration(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if candidate == nil || !request.terminateControlSessions {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	if _, err := schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster(
		request, candidate.selector,
	); err != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	terminator, ok := candidate.root.(schema56PostgresAdminPlaneProcessDeathControlSessionTerminator)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return candidate.runStoppedGeneration(ctx, request, true)
}

func (candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate) runStoppedGeneration(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	terminateControlSessions bool,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		request.terminateControlSessions != terminateControlSessions ||
		schema56PostgresExternalAdminPlaneValidateSelector(candidate.selector) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(candidate.root) ||
		schema56PostgresExternalAdminPlaneNilInterface(candidate.source) ||
		schema56PostgresAdminPlaneValidateCrashManifest(candidate.manifest) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
			request, candidate.selector, candidate.manifest, time.Now(),
		) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	authority, ok := candidate.root.(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	authorizationGate := &schema56PostgresAdminPlaneProcessDeathAuthorizationGate{}
	var authorizationErr error
	func() {
		defer func() {
			if recover() != nil {
				authorizationErr = errSchema56PostgresAdminPlaneProcessDeathRecovery
			}
		}()
		authorizationErr = authority.withAuthorizedProcessDeathObservation(
			ctx,
			request,
			func(
				authorizedContext context.Context,
				evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
			) error {
				return authorizationGate.invoke(
					authorizedContext, candidate, request, evidence, terminateControlSessions,
				)
			},
		)
	}()
	authorizationSnapshot, authorizationGateErr := authorizationGate.closeAndWait(ctx)
	if authorizationErr != nil || authorizationGateErr != nil ||
		authorizationSnapshot.err != nil || authorizationSnapshot.attempts != 1 ||
		authorizationSnapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
			request, authorizationSnapshot.evidence, time.Now(),
		) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(
			authorizationSnapshot.observation, candidate.manifest,
		) != nil ||
		authorizationSnapshot.observation.currentOwner.externalAuthoritySHA !=
			authorizationSnapshot.evidence.externalAuthoritySHA {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return authorizationSnapshot.observation, nil
}

func (candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate) observeAuthorizedStoppedGeneration(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	authorization schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
	terminateControlSessions bool,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		request.terminateControlSessions != terminateControlSessions ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
			request, candidate.selector, candidate.manifest, time.Now(),
		) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
			request, authorization, time.Now(),
		) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate := &schema56PostgresAdminPlaneProcessDeathGate{}
	var authorityErr error
	func() {
		defer func() {
			if recover() != nil {
				authorityErr = errSchema56PostgresAdminPlaneProcessDeathRecovery
			}
		}()
		authorityErr = candidate.root.withExclusiveCrashRecoveryOwner(
			ctx,
			candidate.selector,
			request.stoppedReceiptSHA256,
			func(
				ownerContext context.Context,
				evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
			) error {
				return gate.invoke(
					ownerContext, candidate, request, evidence, terminateControlSessions,
				)
			},
		)
	}()
	snapshot, gateErr := gate.closeAndWait(ctx)
	if authorityErr != nil || gateErr != nil || snapshot.err != nil ||
		snapshot.attempts != 1 || snapshot.violation ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			candidate.selector, request.stoppedReceiptSHA256, snapshot.evidence,
		) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(
			snapshot.observation, candidate.manifest,
		) != nil || snapshot.observation.currentOwner.externalAuthoritySHA !=
		authorization.externalAuthoritySHA {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return snapshot.observation, nil
}

func (candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate) observeUnderOwner(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	terminateControlSessions bool,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if candidate == nil || ctx == nil || ctx.Err() != nil ||
		request.terminateControlSessions != terminateControlSessions ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			candidate.selector, request.stoppedReceiptSHA256, evidence,
		) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	owner := schema56PostgresAdminPlaneCrashOwner{
		selectorSHA256: evidence.selectorSHA256,
		ownerID:        evidence.ownerID, epoch: evidence.epoch,
		externalAuthoritySHA: evidence.externalAuthoritySHA,
		admissionClosed:      evidence.admissionClosed,
	}
	owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(owner)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       evidence.selectorSHA256,
		stoppedReceiptSHA256: request.stoppedReceiptSHA256,
		manifestSHA256:       candidate.manifest.factsSHA256,
	}
	if terminateControlSessions {
		roster, err := schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster(
			request, candidate.selector,
		)
		terminator, ok := candidate.root.(schema56PostgresAdminPlaneProcessDeathControlSessionTerminator)
		if err != nil || !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) ||
			terminator.terminateExactCrashControlSessionsCandidate(
				ctx, candidate.selector, evidence, roster,
			) != nil {
			return schema56PostgresAdminPlaneProcessDeathObservation{},
				errSchema56PostgresAdminPlaneProcessDeathRecovery
		}
	}
	snapshot, err := candidate.source.readProcessDeathState(
		ctx, key, owner,
	)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return schema56PostgresAdminPlaneProcessDeathObservationFromSnapshot(
		key, owner, snapshot, candidate.manifest,
	)
}

func schema56PostgresAdminPlaneProcessDeathObservationFromSnapshot(
	key schema56PostgresAdminPlaneCrashKey,
	owner schema56PostgresAdminPlaneCrashOwner,
	snapshot schema56PostgresAdminPlaneProcessDeathReadSnapshot,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (schema56PostgresAdminPlaneProcessDeathObservation, error) {
	if schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(owner) != nil ||
		schema56PostgresAdminPlaneValidateCrashChain(snapshot.records, manifest) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	latest := snapshot.records[len(snapshot.records)-1]
	if latest.key != key || owner.epoch < latest.owner.epoch ||
		owner.externalAuthoritySHA != latest.owner.externalAuthoritySHA {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	hold, err := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
		latest.phase, snapshot.markerVersion, snapshot.markerDirty,
	)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{}, err
	}
	recoveryHold, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(
		latest.phase, snapshot.targetSQLState,
	)
	if err != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{}, err
	}
	observation := schema56PostgresAdminPlaneProcessDeathObservation{
		key: key, hold: hold, phase: latest.phase,
		markerVersion: snapshot.markerVersion, markerDirty: snapshot.markerDirty,
		latestRecord: latest, currentOwner: owner,
		chainLength: uint8(len(snapshot.records)), admissionClosed: true,
		targetSQLState: snapshot.targetSQLState, recoveryHold: recoveryHold,
		targetCatalogSHA256:       snapshot.targetCatalogSHA256,
		targetAuthorizationSHA256: snapshot.targetAuthorizationSHA256,
		targetBusinessSHA256:      snapshot.targetBusinessSHA256,
	}
	if schema56PostgresAdminPlaneValidateProcessDeathObservation(observation, manifest) != nil {
		return schema56PostgresAdminPlaneProcessDeathObservation{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return observation, nil
}

func schema56PostgresAdminPlaneProcessDeathHoldForMarker(
	phase schema56PostgresAdminPlaneDurablePhase,
	markerVersion uint,
	markerDirty bool,
) (schema56PostgresAdminPlaneProcessDeathHold, error) {
	switch phase {
	case schema56PostgresAdminPlaneDurableStopped55:
		if markerVersion == 55 && !markerDirty {
			return schema56PostgresAdminPlaneProcessDeathHoldStopped55, nil
		}
	case schema56PostgresAdminPlaneDurableDirty56:
		if markerVersion == 56 && markerDirty {
			return schema56PostgresAdminPlaneProcessDeathHoldDirty56, nil
		}
	case schema56PostgresAdminPlaneDurableClean56:
		if markerVersion == 56 && !markerDirty {
			return schema56PostgresAdminPlaneProcessDeathHoldClean56, nil
		}
	}
	return 0, errSchema56PostgresAdminPlaneProcessDeathRecovery
}

func schema56PostgresAdminPlaneValidateProcessDeathObservation(
	value schema56PostgresAdminPlaneProcessDeathObservation,
	manifest schema56PostgresAdminPlaneCrashManifest,
) error {
	if schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashKey(value.key) != nil ||
		schema56PostgresAdminPlaneValidateCrashRecord(value.latestRecord, manifest) != nil ||
		schema56PostgresAdminPlaneValidateCrashOwner(value.currentOwner) != nil ||
		value.latestRecord.key != value.key || value.latestRecord.phase != value.phase ||
		value.chainLength != uint8(value.phase) || !value.admissionClosed ||
		value.currentOwner.selectorSHA256 != value.key.selectorSHA256 ||
		value.currentOwner.externalAuthoritySHA != value.latestRecord.owner.externalAuthoritySHA ||
		value.currentOwner.epoch < value.latestRecord.owner.epoch {
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	hold, err := schema56PostgresAdminPlaneProcessDeathHoldForMarker(
		value.phase, value.markerVersion, value.markerDirty,
	)
	if err != nil || hold != value.hold {
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	recoveryHold, err := schema56PostgresAdminPlaneProcessDeathSQLRecoveryHoldForState(
		value.phase, value.targetSQLState,
	)
	if err != nil || recoveryHold != value.recoveryHold ||
		schema56PostgresAdminPlaneValidateProcessDeathTargetSQLEvidence(value) != nil {
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	return nil
}

type schema56PostgresAdminPlaneProcessDeathGate struct {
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

type schema56PostgresAdminPlaneProcessDeathGateSnapshot struct {
	attempts    uint32
	violation   bool
	evidence    schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

func (gate *schema56PostgresAdminPlaneProcessDeathGate) invoke(
	ctx context.Context,
	candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	terminateControlSessions bool,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.inFlight = true
	gate.mu.Unlock()
	var observation schema56PostgresAdminPlaneProcessDeathObservation
	defer func() {
		panicValue := recover()
		if panicValue != nil {
			resultErr = errSchema56PostgresAdminPlaneProcessDeathRecovery
		}
		gate.mu.Lock()
		gate.inFlight = false
		gate.evidence = evidence
		gate.observation = observation
		gate.err = resultErr
		if panicValue != nil {
			gate.violation = true
		}
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	observation, resultErr = candidate.observeUnderOwner(
		ctx, request, evidence, terminateControlSessions,
	)
	return resultErr
}

func (gate *schema56PostgresAdminPlaneProcessDeathGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlaneProcessDeathGateSnapshot, error) {
	if gate == nil {
		return schema56PostgresAdminPlaneProcessDeathGateSnapshot{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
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
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	select {
	case <-done:
	case <-waitContext.Done():
		return schema56PostgresAdminPlaneProcessDeathGateSnapshot{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresAdminPlaneProcessDeathGate) snapshotLocked() schema56PostgresAdminPlaneProcessDeathGateSnapshot {
	return schema56PostgresAdminPlaneProcessDeathGateSnapshot{
		attempts: gate.attempts, violation: gate.violation,
		evidence: gate.evidence, observation: gate.observation, err: gate.err,
	}
}

type schema56PostgresAdminPlaneProcessDeathAuthorizationGate struct {
	mu          sync.Mutex
	attempts    uint32
	inFlight    bool
	closed      bool
	violation   bool
	done        chan struct{}
	evidence    schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

type schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot struct {
	attempts    uint32
	violation   bool
	evidence    schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence
	observation schema56PostgresAdminPlaneProcessDeathObservation
	err         error
}

func (gate *schema56PostgresAdminPlaneProcessDeathAuthorizationGate) invoke(
	ctx context.Context,
	candidate *schema56PostgresAdminPlaneProcessDeathRecoveryCandidate,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
	terminateControlSessions bool,
) (resultErr error) {
	if gate == nil {
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.mu.Lock()
	gate.attempts++
	if gate.closed || gate.attempts != 1 || gate.inFlight {
		gate.violation = true
		gate.mu.Unlock()
		return errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.inFlight = true
	gate.mu.Unlock()
	var observation schema56PostgresAdminPlaneProcessDeathObservation
	defer func() {
		panicValue := recover()
		if panicValue != nil {
			resultErr = errSchema56PostgresAdminPlaneProcessDeathRecovery
		}
		gate.mu.Lock()
		gate.inFlight = false
		gate.evidence = evidence
		gate.observation = observation
		gate.err = resultErr
		if panicValue != nil {
			gate.violation = true
		}
		if gate.closed && gate.done != nil {
			close(gate.done)
			gate.done = nil
		}
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	observation, resultErr = candidate.observeAuthorizedStoppedGeneration(
		ctx, request, evidence, terminateControlSessions,
	)
	return resultErr
}

func (gate *schema56PostgresAdminPlaneProcessDeathAuthorizationGate) closeAndWait(
	ctx context.Context,
) (schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot, error) {
	if gate == nil {
		return schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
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
		context.WithoutCancel(schema56PostgresAdminPlaneNonNilContext(ctx)),
		schema56PostgresAdminPlaneCrashResolveTimeout,
	)
	defer cancel()
	select {
	case <-done:
	case <-waitContext.Done():
		return schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot{},
			errSchema56PostgresAdminPlaneProcessDeathRecovery
	}
	gate.mu.Lock()
	snapshot := gate.snapshotLocked()
	gate.mu.Unlock()
	return snapshot, nil
}

func (gate *schema56PostgresAdminPlaneProcessDeathAuthorizationGate) snapshotLocked() schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot {
	return schema56PostgresAdminPlaneProcessDeathAuthorizationGateSnapshot{
		attempts: gate.attempts, violation: gate.violation,
		evidence: gate.evidence, observation: gate.observation, err: gate.err,
	}
}
