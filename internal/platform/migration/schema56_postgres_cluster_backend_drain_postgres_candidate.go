package migration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"sync"
	"time"
)

var errSchema56PostgresClusterBackendDrainPostgresCandidate = errors.New(
	"schema56 PostgreSQL cluster-backend drain adapter candidate refused",
)

const schema56PostgresClusterBackendDrainLiveCandidateSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
)
SELECT a.pid::bigint,a.backend_start,a.application_name::text,
	session_user::text,current_user::text,a.datid::bigint,a.datname::text,
	control.system_identifier,
	pg_catalog.current_setting('server_version_num')::integer,
	pg_catalog.pg_is_in_recovery(),
	pg_catalog.current_setting('transaction_isolation')::text,
	(pg_catalog.current_setting('transaction_read_only')='on'),
	pg_catalog.current_setting('synchronous_commit')::text,
	pg_catalog.clock_timestamp(),
	pg_catalog.current_setting('max_parallel_workers_per_gather')::integer
FROM pg_catalog.pg_stat_activity AS a
CROSS JOIN snapshot
CROSS JOIN control
WHERE a.pid=pg_catalog.pg_backend_pid()
  AND a.backend_type='client backend'`

type schema56PostgresClusterBackendDrainPostgresDependenciesCandidate struct {
	input    schema56PostgresClusterBackendDrainInput
	executor schema56PostgresClusterBackendDrainExecutor
}

type schema56PostgresClusterBackendDrainHostAdminAttestorCandidate func(
	context.Context,
) (postgresControlSessionIdentity, error)

type schema56PostgresClusterBackendDrainHostAdminContextCandidate struct {
	identity postgresControlSessionIdentity
	digest   [sha256.Size]byte
	attest   schema56PostgresClusterBackendDrainHostAdminAttestorCandidate
}

type schema56PostgresClusterBackendDrainHostAdminContextKeyCandidate struct{}

type schema56PostgresClusterBackendDrainPostgresExecutorCandidate struct {
	input        schema56PostgresClusterBackendDrainInput
	capabilities schema56ProtectedPostgresControlSessionCapabilitySet
	owned        map[postgresControlSessionName]*schema56OwnedPostgresControlSession
	hostAdmin    schema56PostgresClusterBackendDrainHostAdminContextCandidate
	mu           sync.Mutex
	candidates   []schema56PostgresClusterBackendDrainCandidate
}

var _ schema56PostgresClusterBackendDrainExecutor = (*schema56PostgresClusterBackendDrainPostgresExecutorCandidate)(nil)

// newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate derives
// the third-stage dependency set only from a live phase-scoped outer+migration
// capability pair, the five local control sessions, the retained host-admin
// attestor, and the known-committed cluster-admission receipt. It accepts no
// connection, SQL, identity roster,
// executor, candidate fingerprint, or signalling function from its caller.
func newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	receipt schema56PostgresClusterAdmissionFenceReceipt,
) (schema56PostgresClusterBackendDrainPostgresDependenciesCandidate, error) {
	refused := schema56PostgresClusterBackendDrainPostgresDependenciesCandidate{}
	if ctx == nil || ctx.Err() != nil || plane == nil ||
		schema56PostgresClusterBackendDrainValidateAdmission(receipt) != nil {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	capabilities, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if err != nil || len(capabilities.capabilities) != 2 {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	outerCapability, outerOK := capabilities.capability(postgresControlSessionOuterOperationLock)
	migrationCapability, migrationOK := capabilities.capability(postgresControlSessionMigrationDriver)
	if !outerOK || !migrationOK || outerCapability == nil || migrationCapability == nil ||
		outerCapability.phaseLease == nil || outerCapability.phaseLease != migrationCapability.phaseLease ||
		!outerCapability.phaseLease.active.Load() ||
		outerCapability.clusterBackendDrainLiveFn == nil ||
		migrationCapability.clusterBackendDrainLiveFn == nil ||
		migrationCapability.clusterBackendDrainObservationFn == nil ||
		migrationCapability.clusterBackendDrainSignallingFn == nil {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	hostAdmin, ok := ctx.Value(schema56PostgresClusterBackendDrainHostAdminContextKeyCandidate{}).(schema56PostgresClusterBackendDrainHostAdminContextCandidate)
	if !ok || hostAdmin.attest == nil {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	input := schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: receipt,
		OuterOperationLock:           outerCapability.expectedIdentity,
		MigrationDriver:              migrationCapability.expectedIdentity,
		HostAdminSession:             hostAdmin.identity,
		HostAdminSessionSHA256:       hostAdmin.digest,
	}
	if schema56PostgresClusterBackendDrainValidateInput(input) != nil {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}

	plane.mu.RLock()
	defer plane.mu.RUnlock()
	target := receipt.targetConnectionFenceReceipt
	if plane.closed || plane.target.DatabaseOID != target.targetDatabaseOID ||
		plane.target.DatabaseName != target.targetDatabaseName ||
		plane.target.ClusterSystemIdentifier != receipt.clusterSystemIdentifier {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	owned := make(map[postgresControlSessionName]*schema56OwnedPostgresControlSession, 3)
	for _, session := range plane.sessions {
		if session == nil || session.connection == nil ||
			(session.identity.Name != postgresControlSessionPreflightControlA &&
				session.identity.Name != postgresControlSessionPreflightControlB &&
				session.identity.Name != postgresControlSessionClusterControl) {
			return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		var expected postgresControlSessionIdentity
		switch session.identity.Name {
		case postgresControlSessionPreflightControlA:
			expected = receipt.preflightControlA
		case postgresControlSessionPreflightControlB:
			expected = receipt.preflightControlB
		case postgresControlSessionClusterControl:
			expected = receipt.clusterControl
		}
		if session.identity != expected || owned[session.identity.Name] != nil {
			return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		owned[session.identity.Name] = session
	}
	if len(owned) != 3 {
		return refused, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	executor := &schema56PostgresClusterBackendDrainPostgresExecutorCandidate{
		input: input, capabilities: capabilities, owned: owned, hostAdmin: hostAdmin,
	}
	return schema56PostgresClusterBackendDrainPostgresDependenciesCandidate{
		input: input, executor: executor,
	}, nil
}

func (executor *schema56PostgresClusterBackendDrainPostgresExecutorCandidate) ReadFreshAllowlistedSessions(
	ctx context.Context,
) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	if executor == nil || ctx == nil || ctx.Err() != nil {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	live := make([]schema56PostgresClusterBackendDrainLiveSession, 0, 6)
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		capability, ok := executor.capabilities.capability(name)
		if !ok || capability == nil || capability.clusterBackendDrainLiveFn == nil {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		observation, err := capability.clusterBackendDrainLiveFn(ctx)
		if err != nil || observation.Identity != capability.expectedIdentity {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		live = append(live, observation)
	}
	hostIdentity, err := executor.hostAdmin.attest(ctx)
	if err != nil || hostIdentity != executor.input.HostAdminSession ||
		schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(hostIdentity) != executor.input.HostAdminSessionSHA256 {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	migrationCapability, ok := executor.capabilities.capability(postgresControlSessionMigrationDriver)
	if !ok || migrationCapability == nil || migrationCapability.clusterBackendDrainLiveFn == nil {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	clock, err := migrationCapability.clusterBackendDrainLiveFn(ctx)
	if err != nil || clock.Identity != migrationCapability.expectedIdentity {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	live = append(live, schema56PostgresClusterBackendDrainLiveSession{
		Identity:                    hostIdentity,
		Readiness:                   clock.Readiness,
		ObservedAt:                  clock.ObservedAt,
		MaxParallelWorkersPerGather: clock.MaxParallelWorkersPerGather,
	})
	for _, name := range []postgresControlSessionName{
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	} {
		session := executor.owned[name]
		if session == nil || session.connection == nil {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		session.operationMu.Lock()
		observation, err := executeSchema56PostgresClusterBackendDrainLiveCandidate(
			ctx,
			name,
			func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
				return session.connection.QueryRowContext(queryCtx, statement, arguments...)
			},
		)
		session.operationMu.Unlock()
		if err != nil || observation.Identity != session.identity {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		live = append(live, observation)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].Identity.Name < live[j].Identity.Name })
	return live, nil
}

func (executor *schema56PostgresClusterBackendDrainPostgresExecutorCandidate) ObserveFreshClusterBackendDrainRound(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	if executor == nil || ctx == nil || ctx.Err() != nil ||
		query != schema56PostgresClusterBackendDrainObserveSQL ||
		!reflect.DeepEqual(arguments, schema56PostgresClusterBackendDrainArguments(executor.input)) {
		return schema56PostgresClusterBackendDrainObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	observation, err := executor.capabilities.withClusterBackendDrainObservationCandidate(ctx, executor.input)
	if err != nil {
		executor.candidates = nil
		return schema56PostgresClusterBackendDrainObservation{}, err
	}
	executor.candidates = append(
		[]schema56PostgresClusterBackendDrainCandidate(nil),
		observation.Candidates...,
	)
	return observation, nil
}

func (executor *schema56PostgresClusterBackendDrainPostgresExecutorCandidate) SignalExactClusterBackendCandidate(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	if executor == nil || ctx == nil || ctx.Err() != nil ||
		query != schema56PostgresClusterBackendDrainSignalSQL || len(arguments) != 66 {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	base := schema56PostgresClusterBackendDrainArguments(executor.input)
	if len(base) != 59 || !reflect.DeepEqual(arguments[:59], base) {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	candidate, err := schema56PostgresClusterBackendDrainCandidateFromArgumentsCandidate(arguments[59:])
	if err != nil || !reflect.DeepEqual(arguments, schema56PostgresClusterBackendDrainSignalArguments(base, candidate)) {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	matched := -1
	for index, observed := range executor.candidates {
		if schema56PostgresClusterBackendDrainSameCandidate(observed, candidate) {
			matched = index
			break
		}
	}
	if matched < 0 {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	// A signal attempt is single-use even when its result is unknown. The state
	// machine must obtain a fresh complete observation before another attempt.
	executor.candidates = append(executor.candidates[:matched], executor.candidates[matched+1:]...)
	return executor.capabilities.withClusterBackendDrainSignalCandidate(ctx, executor.input, candidate)
}

func (executor *schema56PostgresClusterBackendDrainPostgresExecutorCandidate) WaitForNextClusterBackendDrainRound(
	ctx context.Context,
	delay time.Duration,
) error {
	if executor == nil || ctx == nil || ctx.Err() != nil ||
		delay != schema56PostgresClusterBackendDrainPollInterval {
		return errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errSchema56PostgresClusterBackendDrainPostgresCandidate
	case <-timer.C:
		return nil
	}
}

func (capabilities schema56ProtectedPostgresControlSessionCapabilitySet) withClusterBackendDrainObservationCandidate(
	ctx context.Context,
	input schema56PostgresClusterBackendDrainInput,
) (schema56PostgresClusterBackendDrainObservation, error) {
	outer, outerOK := capabilities.capability(postgresControlSessionOuterOperationLock)
	migration, migrationOK := capabilities.capability(postgresControlSessionMigrationDriver)
	if !outerOK || !migrationOK || outer == nil || migration == nil ||
		outer.phaseLease == nil || outer.phaseLease != migration.phaseLease ||
		!outer.phaseLease.active.Load() || migration.clusterBackendDrainObservationFn == nil ||
		outer.expectedIdentity != input.OuterOperationLock ||
		migration.expectedIdentity != input.MigrationDriver ||
		schema56PostgresClusterBackendDrainValidateInput(input) != nil {
		return schema56PostgresClusterBackendDrainObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var observation schema56PostgresClusterBackendDrainObservation
	err := outer.withFreshAttestationLease(ctx, func(attestation schema56ProtectedPostgresControlSessionAttestation) error {
		migrationAttestation, err := migration.freshAttestation(ctx)
		if err != nil || attestation.Identity != input.OuterOperationLock ||
			migrationAttestation.Identity != input.MigrationDriver {
			return errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		jointCtx := context.WithValue(ctx, schema56ProtectedPostgresControlSessionJointDrainContextKey{}, outer.phaseLease)
		observation, err = migration.clusterBackendDrainObservationFn(
			jointCtx,
			schema56PostgresClusterBackendDrainArguments(input),
		)
		if err != nil {
			return errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		return nil
	})
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return observation, nil
}

func (capabilities schema56ProtectedPostgresControlSessionCapabilitySet) withClusterBackendDrainSignalCandidate(
	ctx context.Context,
	input schema56PostgresClusterBackendDrainInput,
	candidate schema56PostgresClusterBackendDrainCandidate,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	outer, outerOK := capabilities.capability(postgresControlSessionOuterOperationLock)
	migration, migrationOK := capabilities.capability(postgresControlSessionMigrationDriver)
	if !outerOK || !migrationOK || outer == nil || migration == nil ||
		outer.phaseLease == nil || outer.phaseLease != migration.phaseLease ||
		!outer.phaseLease.active.Load() || migration.clusterBackendDrainSignallingFn == nil ||
		outer.expectedIdentity != input.OuterOperationLock ||
		migration.expectedIdentity != input.MigrationDriver ||
		schema56PostgresClusterBackendDrainValidateInput(input) != nil ||
		candidate.PID <= 0 || candidate.BackendStart.IsZero() || candidate.RoleOID == 0 ||
		candidate.RoleName == "" || candidate.DatabaseOID == 0 || candidate.DatabaseName == "" {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var observation schema56PostgresClusterBackendDrainSignalObservation
	err := outer.withFreshAttestationLease(ctx, func(attestation schema56ProtectedPostgresControlSessionAttestation) error {
		migrationAttestation, err := migration.freshAttestation(ctx)
		if err != nil || attestation.Identity != input.OuterOperationLock ||
			migrationAttestation.Identity != input.MigrationDriver {
			return errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		arguments := schema56PostgresClusterBackendDrainSignalArguments(
			schema56PostgresClusterBackendDrainArguments(input),
			candidate,
		)
		jointCtx := context.WithValue(ctx, schema56ProtectedPostgresControlSessionJointDrainContextKey{}, outer.phaseLease)
		observation, err = migration.clusterBackendDrainSignallingFn(jointCtx, arguments)
		if err != nil {
			return errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		return nil
	})
	if err != nil {
		return schema56PostgresClusterBackendDrainSignalObservation{},
			errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return observation, nil
}

func schema56PostgresClusterBackendDrainCandidateFromArgumentsCandidate(
	arguments []any,
) (schema56PostgresClusterBackendDrainCandidate, error) {
	if len(arguments) != 7 {
		return schema56PostgresClusterBackendDrainCandidate{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	pid, pidOK := arguments[0].(int32)
	backendStart, startOK := arguments[1].(time.Time)
	applicationName, applicationOK := arguments[2].(string)
	roleOID, roleOIDOK := arguments[3].(int64)
	roleName, roleOK := arguments[4].(string)
	databaseOID, databaseOIDOK := arguments[5].(int64)
	databaseName, databaseOK := arguments[6].(string)
	if !pidOK || !startOK || !applicationOK || !roleOIDOK || !roleOK ||
		!databaseOIDOK || !databaseOK || pid <= 0 || backendStart.IsZero() ||
		roleOID <= 0 || roleOID > 1<<32-1 || databaseOID <= 0 || databaseOID > 1<<32-1 {
		return schema56PostgresClusterBackendDrainCandidate{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return schema56PostgresClusterBackendDrainCandidate{
		PID: pid, BackendStart: backendStart, ApplicationName: applicationName,
		RoleOID: uint32(roleOID), RoleName: roleName,
		DatabaseOID: uint32(databaseOID), DatabaseName: databaseName,
	}, nil
}

func executeSchema56PostgresClusterBackendDrainLiveCandidate(
	ctx context.Context,
	name postgresControlSessionName,
	queryRow postgresIdentityQueryRow,
) (schema56PostgresClusterBackendDrainLiveSession, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil {
		return schema56PostgresClusterBackendDrainLiveSession{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var (
		pidRaw, databaseOIDRaw, serverRaw, maxParallelRaw int64
		backendStart, observedAt                          time.Time
		applicationName, sessionUser, currentUser         string
		databaseName, systemID, isolation, synchronous    string
		inRecovery, readOnly                              bool
	)
	if queryRow(ctx, schema56PostgresClusterBackendDrainLiveCandidateSQL).Scan(
		&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
		&databaseOIDRaw, &databaseName, &systemID, &serverRaw, &inRecovery,
		&isolation, &readOnly, &synchronous, &observedAt, &maxParallelRaw,
	) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
		databaseOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 ||
		maxParallelRaw < 0 || maxParallelRaw > 1<<31-1 {
		return schema56PostgresClusterBackendDrainLiveSession{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	live := schema56PostgresClusterBackendDrainLiveSession{
		Identity: postgresControlSessionIdentity{
			Name: name, PID: int32(pidRaw), BackendStart: backendStart,
			ApplicationName: applicationName, SessionUser: sessionUser,
			CurrentUser: currentUser, DatabaseOID: uint32(databaseOIDRaw),
			DatabaseName: databaseName, ClusterSystemIdentifier: systemID,
		},
		Readiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverRaw), InRecovery: inRecovery,
			TransactionIsolation: isolation, TransactionReadOnly: readOnly,
			SynchronousCommit: synchronous,
		},
		ObservedAt: observedAt, MaxParallelWorkersPerGather: int32(maxParallelRaw),
	}
	if validatePostgresControlSessionIdentity(live.Identity) != nil ||
		schema56DatabaseConnectionFenceValidateReadiness(live.Readiness) != nil ||
		live.ObservedAt.IsZero() || live.MaxParallelWorkersPerGather != 0 {
		return schema56PostgresClusterBackendDrainLiveSession{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return live, nil
}

func executeSchema56PostgresClusterBackendDrainObservationCandidate(
	ctx context.Context,
	queryRow postgresIdentityQueryRow,
	arguments []any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil || len(arguments) != 59 {
		return schema56PostgresClusterBackendDrainObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var (
		databaseRosterJSON, allowlistJSON, candidateJSON  []byte
		pidRaw, databaseOIDRaw, serverRaw                 int64
		maxPrepared, maxWorkers, maxParallel              int64
		maxParallelMaint, maxParallelGather               int64
		maxWALSenders, maxSlots, autovacuumWorkers        int64
		markerRows, markerVersion                         int64
		prepared, slots, subscriptions, nonClientHazards  int64
		clientBackends, candidateBackends                 int64
		backendStart, observedAt                          time.Time
		applicationName, sessionUser, currentUser         string
		databaseName, systemID, isolation, synchronous    string
		sharedPreload, sessionPreload, localPreload       string
		archiveMode                                       string
		inRecovery, readOnly, autovacuum, trackActivities bool
		markerDirty, safeToSignal, activityExactSix       bool
	)
	if queryRow(ctx, schema56PostgresClusterBackendDrainObserveSQL, arguments...).Scan(
		&databaseRosterJSON, &allowlistJSON, &pidRaw, &backendStart, &applicationName,
		&sessionUser, &currentUser, &databaseOIDRaw, &databaseName, &systemID,
		&serverRaw, &inRecovery, &isolation, &readOnly, &synchronous, &observedAt,
		&maxPrepared, &maxWorkers, &maxParallel, &maxParallelMaint, &maxParallelGather,
		&maxWALSenders, &maxSlots, &autovacuum, &autovacuumWorkers, &sharedPreload,
		&sessionPreload, &localPreload, &archiveMode, &trackActivities, &markerRows,
		&markerVersion, &markerDirty, &prepared, &slots, &subscriptions,
		&nonClientHazards, &clientBackends, &candidateBackends, &candidateJSON,
		&safeToSignal, &activityExactSix,
	) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
		databaseOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 ||
		!schema56PostgresClusterBackendDrainCandidateInt32sFit(
			maxPrepared, maxWorkers, maxParallel, maxParallelMaint,
			maxParallelGather, maxWALSenders, maxSlots, autovacuumWorkers,
		) {
		return schema56PostgresClusterBackendDrainObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	roster, err := schema56PostgresClusterBackendDrainDecodeRosterCandidate(databaseRosterJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	allowlist, err := schema56PostgresClusterBackendDrainDecodeAllowlistCandidate(allowlistJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	candidates, err := schema56PostgresClusterBackendDrainDecodeCandidatesCandidate(candidateJSON)
	if err != nil {
		return schema56PostgresClusterBackendDrainObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return schema56PostgresClusterBackendDrainObservation{
		DatabaseRoster: roster, AllowlistedSessions: allowlist,
		SignalIdentity: postgresControlSessionIdentity{
			Name: postgresControlSessionMigrationDriver, PID: int32(pidRaw),
			BackendStart: backendStart, ApplicationName: applicationName,
			SessionUser: sessionUser, CurrentUser: currentUser,
			DatabaseOID: uint32(databaseOIDRaw), DatabaseName: databaseName,
			ClusterSystemIdentifier: systemID,
		},
		SignalReadiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverRaw), InRecovery: inRecovery,
			TransactionIsolation: isolation, TransactionReadOnly: readOnly,
			SynchronousCommit: synchronous,
		},
		SignalObservedAt: observedAt, ClusterSystemIdentifier: systemID,
		Profile: schema56PostgresClusterBackendDrainServerProfile{
			MaxPreparedTransactions: int32(maxPrepared), MaxWorkerProcesses: int32(maxWorkers),
			MaxParallelWorkers: int32(maxParallel), MaxParallelMaintenanceWorkers: int32(maxParallelMaint),
			MaxParallelWorkersPerGather: int32(maxParallelGather), MaxWALSenders: int32(maxWALSenders),
			MaxReplicationSlots: int32(maxSlots), Autovacuum: autovacuum,
			AutovacuumMaxWorkers: int32(autovacuumWorkers), SharedPreloadLibraries: sharedPreload,
			SessionPreloadLibraries: sessionPreload, LocalPreloadLibraries: localPreload,
			ArchiveMode: archiveMode, TrackActivities: trackActivities,
		},
		MarkerRowCount: markerRows, MarkerVersion: markerVersion, MarkerDirty: markerDirty,
		PreparedTransactions: prepared, ReplicationSlots: slots, Subscriptions: subscriptions,
		NonClientHazards: nonClientHazards, ClientBackendCount: clientBackends,
		CandidateBackends: candidateBackends, Candidates: candidates,
		SafeToSignal: safeToSignal, ActivityExactSix: activityExactSix,
	}, nil
}

func executeSchema56PostgresClusterBackendDrainSignalCandidate(
	ctx context.Context,
	queryRow postgresIdentityQueryRow,
	arguments []any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	if ctx == nil || ctx.Err() != nil || queryRow == nil || len(arguments) != 66 {
		return schema56PostgresClusterBackendDrainSignalObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	var (
		candidatePIDRaw, candidateRoleOIDRaw, candidateDatabaseOID int64
		pidRaw, databaseOIDRaw, serverRaw                          int64
		matched, attempts, failures                                int64
		candidateStart, backendStart, observedAt                   time.Time
		candidateApplication, candidateRoleName                    string
		candidateDatabaseName, applicationName                     string
		sessionUser, currentUser, databaseName                     string
		systemID, isolation, synchronous                           string
		inRecovery, readOnly, safeToSignal                         bool
	)
	if queryRow(ctx, schema56PostgresClusterBackendDrainSignalSQL, arguments...).Scan(
		&candidatePIDRaw, &candidateStart, &candidateApplication, &candidateRoleOIDRaw,
		&candidateRoleName, &candidateDatabaseOID, &candidateDatabaseName,
		&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
		&databaseOIDRaw, &databaseName, &systemID, &serverRaw, &inRecovery,
		&isolation, &readOnly, &synchronous, &observedAt, &matched, &attempts,
		&failures, &safeToSignal,
	) != nil || candidatePIDRaw <= 0 || candidatePIDRaw > 1<<31-1 ||
		candidateRoleOIDRaw <= 0 || candidateRoleOIDRaw > 1<<32-1 ||
		candidateDatabaseOID <= 0 || candidateDatabaseOID > 1<<32-1 ||
		pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
		databaseOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 {
		return schema56PostgresClusterBackendDrainSignalObservation{}, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	return schema56PostgresClusterBackendDrainSignalObservation{
		Candidate: schema56PostgresClusterBackendDrainCandidate{
			PID: int32(candidatePIDRaw), BackendStart: candidateStart,
			ApplicationName: candidateApplication, RoleOID: uint32(candidateRoleOIDRaw),
			RoleName: candidateRoleName, DatabaseOID: uint32(candidateDatabaseOID),
			DatabaseName: candidateDatabaseName,
		},
		SignalIdentity: postgresControlSessionIdentity{
			Name: postgresControlSessionMigrationDriver, PID: int32(pidRaw),
			BackendStart: backendStart, ApplicationName: applicationName,
			SessionUser: sessionUser, CurrentUser: currentUser,
			DatabaseOID: uint32(databaseOIDRaw), DatabaseName: databaseName,
			ClusterSystemIdentifier: systemID,
		},
		SignalReadiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverRaw), InRecovery: inRecovery,
			TransactionIsolation: isolation, TransactionReadOnly: readOnly,
			SynchronousCommit: synchronous,
		},
		SignalObservedAt: observedAt, ClusterSystemIdentifier: systemID,
		Matched: matched, TerminationAttempts: attempts,
		TerminationFailures: failures, SafeToSignal: safeToSignal,
	}, nil
}

func schema56PostgresClusterBackendDrainCandidateInt32sFit(values ...int64) bool {
	for _, value := range values {
		if value < 0 || value > 1<<31-1 {
			return false
		}
	}
	return true
}

func schema56PostgresClusterBackendDrainDecodeRosterCandidate(encoded []byte) ([]schema56PostgresClusterAdmissionFenceDatabaseRow, error) {
	var rows []struct {
		DatabaseOID      *uint32 `json:"database_oid"`
		DatabaseName     *string `json:"database_name"`
		DatabaseOwner    *string `json:"database_owner"`
		AllowConnections *bool   `json:"allow_connections"`
		IsTemplate       *bool   `json:"is_template"`
	}
	if len(encoded) == 0 || json.Unmarshal(encoded, &rows) != nil || len(rows) > 4 {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	decoded := make([]schema56PostgresClusterAdmissionFenceDatabaseRow, 0, len(rows))
	for _, row := range rows {
		if row.DatabaseOID == nil || row.DatabaseName == nil || row.DatabaseOwner == nil ||
			row.AllowConnections == nil || row.IsTemplate == nil {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		decoded = append(decoded, schema56PostgresClusterAdmissionFenceDatabaseRow{
			DatabaseOID: *row.DatabaseOID, DatabaseName: *row.DatabaseName,
			DatabaseOwner: *row.DatabaseOwner, AllowConnections: *row.AllowConnections,
			IsTemplate: *row.IsTemplate,
		})
	}
	return decoded, nil
}

func schema56PostgresClusterBackendDrainDecodeAllowlistCandidate(encoded []byte) ([]schema56PostgresClusterBackendDrainSessionObservation, error) {
	var rows []struct {
		Name            *string    `json:"name"`
		PID             *int32     `json:"pid"`
		BackendStart    *time.Time `json:"backend_start"`
		ApplicationName *string    `json:"application_name"`
		RoleName        *string    `json:"role_name"`
		DatabaseOID     *uint32    `json:"database_oid"`
		DatabaseName    *string    `json:"database_name"`
	}
	if len(encoded) == 0 || json.Unmarshal(encoded, &rows) != nil || len(rows) != 6 {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	decoded := make([]schema56PostgresClusterBackendDrainSessionObservation, 0, len(rows))
	for _, row := range rows {
		if row.Name == nil || row.PID == nil || row.BackendStart == nil ||
			row.ApplicationName == nil || row.RoleName == nil || row.DatabaseOID == nil ||
			row.DatabaseName == nil {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		decoded = append(decoded, schema56PostgresClusterBackendDrainSessionObservation{
			Name: postgresControlSessionName(*row.Name), PID: *row.PID,
			BackendStart: *row.BackendStart, ApplicationName: *row.ApplicationName,
			RoleName: *row.RoleName, DatabaseOID: *row.DatabaseOID,
			DatabaseName: *row.DatabaseName,
		})
	}
	return decoded, nil
}

func schema56PostgresClusterBackendDrainDecodeCandidatesCandidate(encoded []byte) ([]schema56PostgresClusterBackendDrainCandidate, error) {
	if len(encoded) == 0 || string(encoded) == "null" {
		return nil, nil
	}
	var rows []struct {
		PID             *int32     `json:"pid"`
		BackendStart    *time.Time `json:"backend_start"`
		ApplicationName *string    `json:"application_name"`
		RoleOID         *uint32    `json:"role_oid"`
		RoleName        *string    `json:"role_name"`
		DatabaseOID     *uint32    `json:"database_oid"`
		DatabaseName    *string    `json:"database_name"`
	}
	if json.Unmarshal(encoded, &rows) != nil {
		return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
	}
	decoded := make([]schema56PostgresClusterBackendDrainCandidate, 0, len(rows))
	for _, row := range rows {
		if row.PID == nil || row.BackendStart == nil || row.ApplicationName == nil ||
			row.RoleOID == nil || row.RoleName == nil || row.DatabaseOID == nil ||
			row.DatabaseName == nil {
			return nil, errSchema56PostgresClusterBackendDrainPostgresCandidate
		}
		decoded = append(decoded, schema56PostgresClusterBackendDrainCandidate{
			PID: *row.PID, BackendStart: *row.BackendStart,
			ApplicationName: *row.ApplicationName, RoleOID: *row.RoleOID,
			RoleName: *row.RoleName, DatabaseOID: *row.DatabaseOID,
			DatabaseName: *row.DatabaseName,
		})
	}
	return decoded, nil
}
