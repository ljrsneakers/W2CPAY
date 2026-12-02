package migration

import (
	"context"
	"errors"
	"strings"
	"sync"
)

var errSchema56PostgresAdminPlaneLazyPreflightCandidate = errors.New(
	"schema56 PostgreSQL admin-plane lazy preflight candidate refused",
)

type schema56PostgresAdminPlaneLazyHeldPreflightCandidate interface {
	targetForwardPreflight
	targetForwardCommittedMarkerResolver
	currentRecord() (schema56PostgresAdminPlaneCrashRecord, error)
}

type schema56PostgresAdminPlaneLazyControlPlaneBuilderCandidate func(
	context.Context,
	schema56PostgresControlPlaneConfig,
) (*schema56PostgresControlPlane, error)

type schema56PostgresAdminPlaneLazyAttestorScopeCandidate func(
	context.Context,
	*schema56PostgresControlPlane,
	schema56PostgresExternalAdminPlaneSelector,
	func(context.Context) error,
) error

type schema56PostgresAdminPlaneLazyHeldBuilderCandidate func(
	context.Context,
	*schema56PostgresExternalAdminPlaneProviderCandidate,
) (schema56PostgresAdminPlaneLazyHeldPreflightCandidate, error)

// schema56PostgresAdminPlaneLazyPreflightCandidate delays C1/C2/K creation
// until the migration driver has bound the real outer and migration sessions
// and issued the current phase capabilities. The cooperative attestor scope
// covers the complete destructive stop transition; the returned lease-held
// preflight then keeps the same external lease through dirty/clean resolution.
// This value is not present in the compiled target registry.
type schema56PostgresAdminPlaneLazyPreflightCandidate struct {
	runContext        context.Context
	targetDatabaseDSN string
	selector          schema56PostgresExternalAdminPlaneSelector
	root              schema56PostgresExternalAdminPlaneRoot
	runtime           *schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	buildPlane        schema56PostgresAdminPlaneLazyControlPlaneBuilderCandidate
	runAttestorScope  schema56PostgresAdminPlaneLazyAttestorScopeCandidate
	buildHeld         schema56PostgresAdminPlaneLazyHeldBuilderCandidate

	operationMu sync.Mutex
	mu          sync.Mutex
	started     bool
	closed      bool
	plane       *schema56PostgresControlPlane
	held        schema56PostgresAdminPlaneLazyHeldPreflightCandidate
	closeErr    error
}

var _ targetForwardPreflight = (*schema56PostgresAdminPlaneLazyPreflightCandidate)(nil)
var _ targetForwardCommittedMarkerResolver = (*schema56PostgresAdminPlaneLazyPreflightCandidate)(nil)

func newSchema56PostgresAdminPlaneLazyPreflightFromRuntimeCandidate(
	runContext context.Context,
	targetDatabaseDSN string,
	runtime *schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate,
	buildPlane schema56PostgresAdminPlaneLazyControlPlaneBuilderCandidate,
	runAttestorScope schema56PostgresAdminPlaneLazyAttestorScopeCandidate,
	buildHeld schema56PostgresAdminPlaneLazyHeldBuilderCandidate,
) (*schema56PostgresAdminPlaneLazyPreflightCandidate, error) {
	if runContext == nil || runContext.Err() != nil ||
		strings.TrimSpace(targetDatabaseDSN) == "" || runtime == nil ||
		runtime.root == nil || runtime.authority == nil || runtime.client == nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(runtime.selector) != nil ||
		buildPlane == nil || runAttestorScope == nil || buildHeld == nil ||
		IsCompiledCandidateTarget(schema56PreflightTarget) || ReleaseSchemaMax != 54 {
		return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	runtime.mu.Lock()
	runtimeClosed := runtime.closed
	runtime.mu.Unlock()
	targetIdentity, err := schema56PostgresExternalAdminPlaneParseRuntimeURL(
		targetDatabaseDSN,
		false,
	)
	if err != nil || runtimeClosed ||
		targetIdentity.database != runtime.selector.targetDatabaseName {
		return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return &schema56PostgresAdminPlaneLazyPreflightCandidate{
		runContext: runContext, targetDatabaseDSN: targetDatabaseDSN,
		selector: runtime.selector, root: runtime.root, runtime: runtime,
		buildPlane: buildPlane, runAttestorScope: runAttestorScope,
		buildHeld: buildHeld,
	}, nil
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) Open(
	string,
) (targetForwardPreflight, error) {
	return nil, errSchema56PostgresAdminPlaneLazyPreflightCandidate
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		input.Current != 55 || input.Target != 56 || input.Authorized != 56 ||
		!input.Candidate || preflight.runContext == nil ||
		preflight.runContext.Err() != nil {
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.operationMu.Lock()
	defer preflight.operationMu.Unlock()
	preflight.mu.Lock()
	if preflight.started || preflight.closed || preflight.buildPlane == nil ||
		preflight.runAttestorScope == nil || preflight.buildHeld == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(preflight.root) {
		preflight.mu.Unlock()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.started = true
	preflight.mu.Unlock()

	plane, err := preflight.buildPlane(ctx, schema56PostgresControlPlaneConfig{
		TargetDatabaseDSN:      preflight.targetDatabaseDSN,
		ClusterControlDatabase: "postgres",
		ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
	})
	if err != nil || validateSchema56PostgresAdminPlaneLazyControlPlaneCandidate(
		plane,
		preflight.selector,
	) != nil {
		if plane != nil {
			_ = plane.Close()
		}
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	provider, err := newSchema56PostgresExternalAdminPlaneProviderCandidate(
		preflight.selector,
		preflight.root,
		schema56PostgresAdminPlaneStopChainDependencies{controlPlane: plane},
	)
	if err != nil {
		_ = plane.Close()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	held, err := preflight.buildHeld(preflight.runContext, provider)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(held) {
		_ = plane.Close()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	var receipt forwardStopReceipt
	err = preflight.runAttestorScope(
		ctx,
		plane,
		preflight.selector,
		func(operationContext context.Context) error {
			var prepareErr error
			receipt, prepareErr = held.Prepare(operationContext, input)
			return prepareErr
		},
	)
	if err != nil || validateForwardStopReceipt(receipt, 55, 56) != nil {
		_ = held.Close()
		_ = plane.Close()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.mu.Lock()
	if preflight.closed || preflight.plane != nil ||
		!schema56PostgresExternalAdminPlaneNilInterface(preflight.held) {
		preflight.mu.Unlock()
		_ = held.Close()
		_ = plane.Close()
		return forwardStopReceipt{}, errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.plane = plane
	preflight.held = held
	preflight.mu.Unlock()
	return receipt, nil
}

func validateSchema56PostgresAdminPlaneLazyControlPlaneCandidate(
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
) error {
	if plane == nil || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.target.DatabaseOID != selector.targetDatabaseOID ||
		plane.target.DatabaseName != selector.targetDatabaseName ||
		plane.target.ClusterSystemIdentifier != selector.clusterSystemID ||
		plane.controlDatabase != "postgres" ||
		plane.expectedMigrationRole != schema56PostgresExpectedMigrationRole ||
		len(plane.identities.all()) != 5 || plane.sessions[0] == nil ||
		plane.sessions[1] == nil || plane.sessions[2] == nil ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(plane.identities.all()) !=
			selector.controlSessionsSHA256 {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if preflight == nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.operationMu.Lock()
	defer preflight.operationMu.Unlock()
	preflight.mu.Lock()
	held := preflight.held
	valid := preflight.started && !preflight.closed &&
		!schema56PostgresExternalAdminPlaneNilInterface(held)
	preflight.mu.Unlock()
	if !valid || held.VerifyCommittedStop(ctx, receipt, phase) != nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) ResolveCommittedMarker(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardCommittedMarkerPhase,
) error {
	if preflight == nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.operationMu.Lock()
	defer preflight.operationMu.Unlock()
	preflight.mu.Lock()
	held := preflight.held
	valid := preflight.started && !preflight.closed &&
		!schema56PostgresExternalAdminPlaneNilInterface(held)
	preflight.mu.Unlock()
	if !valid || held.ResolveCommittedMarker(ctx, receipt, phase) != nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return nil
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) currentRecord() (
	schema56PostgresAdminPlaneCrashRecord,
	error,
) {
	if preflight == nil {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.operationMu.Lock()
	defer preflight.operationMu.Unlock()
	preflight.mu.Lock()
	held := preflight.held
	valid := preflight.started &&
		!schema56PostgresExternalAdminPlaneNilInterface(held)
	preflight.mu.Unlock()
	if !valid {
		return schema56PostgresAdminPlaneCrashRecord{},
			errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	return held.currentRecord()
}

func (preflight *schema56PostgresAdminPlaneLazyPreflightCandidate) Close() error {
	if preflight == nil {
		return errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	preflight.operationMu.Lock()
	defer preflight.operationMu.Unlock()
	preflight.mu.Lock()
	if preflight.closed {
		result := preflight.closeErr
		preflight.mu.Unlock()
		return result
	}
	preflight.closed = true
	held := preflight.held
	plane := preflight.plane
	runtime := preflight.runtime
	preflight.mu.Unlock()
	var failed bool
	if !schema56PostgresExternalAdminPlaneNilInterface(held) && held.Close() != nil {
		failed = true
	}
	if plane != nil && plane.Close() != nil {
		failed = true
	}
	if runtime != nil && runtime.Close() != nil {
		failed = true
	}
	preflight.mu.Lock()
	if failed {
		preflight.closeErr = errSchema56PostgresAdminPlaneLazyPreflightCandidate
	}
	result := preflight.closeErr
	preflight.mu.Unlock()
	return result
}
