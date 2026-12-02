package migration

import (
	"context"
	"errors"
	"time"
)

var errSchema56DatabaseConnectionFencePostgresCandidate = errors.New(
	"schema56 PostgreSQL database-connection fence adapter candidate refused",
)

type schema56DatabaseConnectionFencePostgresDependenciesCandidate struct {
	input     schema56DatabaseConnectionFenceInput
	executor  schema56DatabaseConnectionFenceExecutor
	resolverA schema56DatabaseConnectionFenceFreshTruthResolver
	resolverB schema56DatabaseConnectionFenceFreshTruthResolver
}

type schema56DatabaseConnectionFencePostgresExecutorCandidate struct {
	session           *schema56OwnedPostgresControlSession
	expectedStatement string
}

type schema56DatabaseConnectionFencePostgresResolverCandidate struct {
	session            *schema56OwnedPostgresControlSession
	expectedTargetOID  uint32
	expectedTargetName string
}

var _ schema56DatabaseConnectionFenceExecutor = (*schema56DatabaseConnectionFencePostgresExecutorCandidate)(nil)
var _ schema56DatabaseConnectionFenceFreshTruthResolver = (*schema56DatabaseConnectionFencePostgresResolverCandidate)(nil)

// newSchema56DatabaseConnectionFencePostgresDependenciesCandidate derives the
// complete first-stage dependency set only from the five-session control plane.
// It accepts no caller-supplied SQL, target identity, owner or executor.
func newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
) (schema56DatabaseConnectionFencePostgresDependenciesCandidate, error) {
	if ctx == nil || ctx.Err() != nil || plane == nil {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	snapshot, err := plane.identitySnapshot(ctx)
	if err != nil {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.target.DatabaseOID == 0 || plane.target.DatabaseName == "" ||
		plane.target.ClusterSystemIdentifier == "" {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	sessions := make(map[postgresControlSessionName]*schema56OwnedPostgresControlSession, len(plane.sessions))
	for _, session := range plane.sessions {
		if session == nil || session.connection == nil || session.identity.Name == "" {
			return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		live, exists := snapshot.identity(session.identity.Name)
		if !exists || live != session.identity {
			return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		if _, duplicate := sessions[session.identity.Name]; duplicate {
			return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		sessions[session.identity.Name] = session
	}
	controlA := sessions[postgresControlSessionPreflightControlA]
	controlB := sessions[postgresControlSessionPreflightControlB]
	clusterControl := sessions[postgresControlSessionClusterControl]
	if controlA == nil || controlB == nil || clusterControl == nil ||
		controlA.attestation.TargetDatabaseOID != int64(plane.target.DatabaseOID) ||
		controlB.attestation.TargetDatabaseOID != int64(plane.target.DatabaseOID) ||
		clusterControl.attestation.TargetDatabaseOID != int64(plane.target.DatabaseOID) ||
		controlA.attestation.TargetDatabaseName != plane.target.DatabaseName ||
		controlB.attestation.TargetDatabaseName != plane.target.DatabaseName ||
		clusterControl.attestation.TargetDatabaseName != plane.target.DatabaseName ||
		controlA.attestation.TargetDatabaseOwner == "" ||
		controlA.attestation.TargetDatabaseOwner != controlB.attestation.TargetDatabaseOwner ||
		controlA.attestation.TargetDatabaseOwner != clusterControl.attestation.TargetDatabaseOwner {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	executor, err := newSchema56DatabaseConnectionFencePostgresExecutorCandidate(
		clusterControl,
		plane.target.DatabaseName,
	)
	if err != nil {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{}, err
	}
	resolverA, err := newSchema56DatabaseConnectionFencePostgresResolverCandidate(
		controlA,
		plane.target.DatabaseOID,
		plane.target.DatabaseName,
	)
	if err != nil {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{}, err
	}
	resolverB, err := newSchema56DatabaseConnectionFencePostgresResolverCandidate(
		controlB,
		plane.target.DatabaseOID,
		plane.target.DatabaseName,
	)
	if err != nil {
		return schema56DatabaseConnectionFencePostgresDependenciesCandidate{}, err
	}
	return schema56DatabaseConnectionFencePostgresDependenciesCandidate{
		input: schema56DatabaseConnectionFenceInput{
			TargetDatabaseName:      plane.target.DatabaseName,
			TargetDatabaseOID:       plane.target.DatabaseOID,
			TargetDatabaseOwner:     controlA.attestation.TargetDatabaseOwner,
			ClusterSystemIdentifier: plane.target.ClusterSystemIdentifier,
			PreflightControlA:       controlA.identity,
			PreflightControlB:       controlB.identity,
			ClusterControlIdentity:  clusterControl.identity,
		},
		executor:  executor,
		resolverA: resolverA,
		resolverB: resolverB,
	}, nil
}

func newSchema56DatabaseConnectionFencePostgresExecutorCandidate(
	session *schema56OwnedPostgresControlSession,
	targetDatabaseName string,
) (*schema56DatabaseConnectionFencePostgresExecutorCandidate, error) {
	statement, err := schema56DatabaseConnectionFenceDisableSQL(targetDatabaseName)
	if err != nil || session == nil || session.connection == nil ||
		session.identity.Name != postgresControlSessionClusterControl {
		return nil, errSchema56DatabaseConnectionFencePostgresCandidate
	}
	return &schema56DatabaseConnectionFencePostgresExecutorCandidate{
		session: session, expectedStatement: statement,
	}, nil
}

func newSchema56DatabaseConnectionFencePostgresResolverCandidate(
	session *schema56OwnedPostgresControlSession,
	targetDatabaseOID uint32,
	targetDatabaseName string,
) (*schema56DatabaseConnectionFencePostgresResolverCandidate, error) {
	if session == nil || session.connection == nil || targetDatabaseOID == 0 || targetDatabaseName == "" ||
		(session.identity.Name != postgresControlSessionPreflightControlA &&
			session.identity.Name != postgresControlSessionPreflightControlB) {
		return nil, errSchema56DatabaseConnectionFencePostgresCandidate
	}
	return &schema56DatabaseConnectionFencePostgresResolverCandidate{
		session: session, expectedTargetOID: targetDatabaseOID, expectedTargetName: targetDatabaseName,
	}, nil
}

func (executor *schema56DatabaseConnectionFencePostgresExecutorCandidate) ObserveClusterControlReadiness(
	ctx context.Context,
	query string,
) (schema56DatabaseConnectionFenceControlObservation, error) {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || query != schema56DatabaseConnectionFenceClusterControlReadinessSQL {
		return schema56DatabaseConnectionFenceControlObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	var (
		pidRaw                int64
		backendStart          time.Time
		applicationName       string
		sessionUser           string
		currentUser           string
		controlDatabaseOIDRaw int64
		controlDatabaseName   string
		clusterSystemID       string
		serverVersionRaw      int64
		inRecovery            bool
		transactionIsolation  string
		transactionReadOnly   bool
		synchronousCommit     string
		observedAt            time.Time
	)
	if executor.session.connection.QueryRowContext(ctx, query).Scan(
		&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
		&controlDatabaseOIDRaw, &controlDatabaseName, &clusterSystemID,
		&serverVersionRaw, &inRecovery, &transactionIsolation,
		&transactionReadOnly, &synchronousCommit, &observedAt,
	) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
		controlDatabaseOIDRaw <= 0 || controlDatabaseOIDRaw > 1<<32-1 ||
		serverVersionRaw <= 0 || serverVersionRaw > 1<<32-1 {
		return schema56DatabaseConnectionFenceControlObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	identity := postgresControlSessionIdentity{
		Name: executor.session.identity.Name, PID: int32(pidRaw), BackendStart: backendStart,
		ApplicationName: applicationName, SessionUser: sessionUser, CurrentUser: currentUser,
		DatabaseOID: uint32(controlDatabaseOIDRaw), DatabaseName: controlDatabaseName,
		ClusterSystemIdentifier: clusterSystemID,
	}
	if identity != executor.session.identity {
		return schema56DatabaseConnectionFenceControlObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	return schema56DatabaseConnectionFenceControlObservation{
		Identity: identity,
		Readiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverVersionRaw), InRecovery: inRecovery,
			TransactionIsolation: transactionIsolation, TransactionReadOnly: transactionReadOnly,
			SynchronousCommit: synchronousCommit,
		},
		ObservedAt: observedAt,
	}, nil
}

func (executor *schema56DatabaseConnectionFencePostgresExecutorCandidate) ExecuteDatabaseConnectionFence(
	ctx context.Context,
	statement string,
) error {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || statement == "" || statement != executor.expectedStatement {
		return errSchema56DatabaseConnectionFencePostgresCandidate
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	if _, err := executor.session.connection.ExecContext(ctx, statement); err != nil {
		return errSchema56DatabaseConnectionFencePostgresCandidate
	}
	return nil
}

func (resolver *schema56DatabaseConnectionFencePostgresResolverCandidate) ResolveFreshDatabaseConnectionTruth(
	ctx context.Context,
	query string,
	arguments ...any,
) (schema56DatabaseConnectionFenceTruthObservation, error) {
	if resolver == nil || resolver.session == nil || resolver.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || query != schema56DatabaseConnectionFenceTruthSQL ||
		len(arguments) != 2 {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	targetOID, oidOK := arguments[0].(int64)
	targetName, nameOK := arguments[1].(string)
	if !oidOK || !nameOK || targetOID != int64(resolver.expectedTargetOID) ||
		targetName != resolver.expectedTargetName {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	resolver.session.operationMu.Lock()
	defer resolver.session.operationMu.Unlock()
	queryRow := func(queryCtx context.Context, statement string, values ...any) postgresIdentityRow {
		return resolver.session.connection.QueryRowContext(queryCtx, statement, values...)
	}
	liveIdentity, err := readPostgresControlSessionIdentity(ctx, resolver.session.identity.Name, queryRow)
	if err != nil || liveIdentity != resolver.session.identity {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	rows, err := resolver.session.connection.QueryContext(ctx, query, arguments...)
	if err != nil {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	defer rows.Close()
	observation := schema56DatabaseConnectionFenceTruthObservation{ControlIdentity: liveIdentity}
	for rows.Next() {
		var (
			pidRaw, controlDatabaseOIDRaw, serverVersionRaw, targetDatabaseOIDRaw int64
			backendStart, observedAt                                              time.Time
			applicationName, sessionUser, currentUser, controlDatabaseName        string
			clusterSystemID, transactionIsolation, synchronousCommit              string
			targetDatabaseName, targetDatabaseOwner                               string
			inRecovery, transactionReadOnly, allowConnections, isTemplate         bool
		)
		if rows.Scan(
			&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
			&controlDatabaseOIDRaw, &controlDatabaseName, &clusterSystemID,
			&serverVersionRaw, &inRecovery, &transactionIsolation,
			&transactionReadOnly, &synchronousCommit, &observedAt,
			&targetDatabaseOIDRaw, &targetDatabaseName, &targetDatabaseOwner,
			&allowConnections, &isTemplate,
		) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
			controlDatabaseOIDRaw <= 0 || controlDatabaseOIDRaw > 1<<32-1 ||
			serverVersionRaw <= 0 || serverVersionRaw > 1<<32-1 ||
			targetDatabaseOIDRaw <= 0 || targetDatabaseOIDRaw > 1<<32-1 {
			return schema56DatabaseConnectionFenceTruthObservation{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		rowIdentity := postgresControlSessionIdentity{
			Name: resolver.session.identity.Name, PID: int32(pidRaw), BackendStart: backendStart,
			ApplicationName: applicationName, SessionUser: sessionUser, CurrentUser: currentUser,
			DatabaseOID: uint32(controlDatabaseOIDRaw), DatabaseName: controlDatabaseName,
			ClusterSystemIdentifier: clusterSystemID,
		}
		if rowIdentity != liveIdentity {
			return schema56DatabaseConnectionFenceTruthObservation{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		readiness := schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverVersionRaw), InRecovery: inRecovery,
			TransactionIsolation: transactionIsolation, TransactionReadOnly: transactionReadOnly,
			SynchronousCommit: synchronousCommit,
		}
		if len(observation.Rows) == 0 {
			observation.Readiness = readiness
			observation.ObservedAt = observedAt
		} else if observation.Readiness != readiness || !observation.ObservedAt.Equal(observedAt) {
			return schema56DatabaseConnectionFenceTruthObservation{},
				errSchema56DatabaseConnectionFencePostgresCandidate
		}
		observation.Rows = append(observation.Rows, schema56DatabaseConnectionFenceTruthRow{
			DatabaseOID: uint32(targetDatabaseOIDRaw), DatabaseName: targetDatabaseName,
			DatabaseOwner: targetDatabaseOwner, AllowConnections: allowConnections,
			IsTemplate: isTemplate, ClusterSystemIdentifier: clusterSystemID,
		})
	}
	if rows.Err() != nil {
		return schema56DatabaseConnectionFenceTruthObservation{},
			errSchema56DatabaseConnectionFencePostgresCandidate
	}
	return observation, nil
}
