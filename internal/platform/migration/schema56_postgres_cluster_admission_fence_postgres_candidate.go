package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"reflect"
	"sync"
	"time"
)

var errSchema56PostgresClusterAdmissionFencePostgresCandidate = errors.New(
	"schema56 PostgreSQL cluster-admission fence adapter candidate refused",
)

const schema56PostgresClusterAdmissionFenceTransactionReadinessSQL = `SELECT current_setting('transaction_read_only')::text,
	       current_setting('synchronous_commit')::text`

type schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate struct {
	input     schema56PostgresClusterAdmissionFenceInput
	executor  schema56PostgresClusterAdmissionFenceExecutor
	resolverA schema56PostgresClusterAdmissionFenceFreshTruthResolver
	resolverK schema56PostgresClusterAdmissionFenceFreshTruthResolver
}

type schema56PostgresClusterAdmissionFencePostgresExecutorCandidate struct {
	session *schema56OwnedPostgresControlSession
	receipt schema56DatabaseConnectionFenceReceipt

	mu        sync.Mutex
	observed  bool
	executed  bool
	preRoster []schema56PostgresClusterAdmissionFenceDatabaseRow
}

type schema56PostgresClusterAdmissionFencePostgresResolverCandidate struct {
	session *schema56OwnedPostgresControlSession
	receipt schema56DatabaseConnectionFenceReceipt
}

var _ schema56PostgresClusterAdmissionFenceExecutor = (*schema56PostgresClusterAdmissionFencePostgresExecutorCandidate)(nil)
var _ schema56PostgresClusterAdmissionFenceFreshTruthResolver = (*schema56PostgresClusterAdmissionFencePostgresResolverCandidate)(nil)

// newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate derives
// the complete second-stage dependency set only from the live five-session
// control plane and the known-committed first-stage receipt. It accepts no SQL,
// database roster, connection, executor, or resolver from its caller.
func newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	targetReceipt schema56DatabaseConnectionFenceReceipt,
) (schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate, error) {
	if ctx == nil || ctx.Err() != nil || plane == nil ||
		schema56DatabaseConnectionFenceValidateReceipt(targetReceipt) != nil {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	outcome, err := targetReceipt.outcome()
	if err != nil || outcome != schema56DatabaseConnectionFenceKnownCommitted {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	snapshot, err := plane.targetFencedIdentitySnapshot(ctx, targetReceipt)
	if err != nil {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.target.DatabaseOID != targetReceipt.targetDatabaseOID ||
		plane.target.DatabaseName != targetReceipt.targetDatabaseName ||
		plane.target.ClusterSystemIdentifier != targetReceipt.clusterSystemIdentifier {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	sessions := make(map[postgresControlSessionName]*schema56OwnedPostgresControlSession, len(plane.sessions))
	for _, session := range plane.sessions {
		if session == nil || session.connection == nil || session.identity.Name == "" {
			return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		live, exists := snapshot.identity(session.identity.Name)
		if !exists || live != session.identity {
			return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		if _, duplicate := sessions[session.identity.Name]; duplicate {
			return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		sessions[session.identity.Name] = session
	}
	controlA := sessions[postgresControlSessionPreflightControlA]
	controlB := sessions[postgresControlSessionPreflightControlB]
	clusterControl := sessions[postgresControlSessionClusterControl]
	if controlA == nil || controlB == nil || clusterControl == nil ||
		controlA.identity != targetReceipt.preflightControlA ||
		controlB.identity != targetReceipt.preflightControlB ||
		clusterControl.identity != targetReceipt.clusterControlIdentity ||
		controlA.attestation.TargetDatabaseOwner != targetReceipt.targetDatabaseOwner ||
		controlB.attestation.TargetDatabaseOwner != targetReceipt.targetDatabaseOwner ||
		clusterControl.attestation.TargetDatabaseOwner != targetReceipt.targetDatabaseOwner {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	executor, err := newSchema56PostgresClusterAdmissionFencePostgresExecutorCandidate(
		controlB,
		targetReceipt,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{}, err
	}
	resolverA, err := newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
		controlA,
		targetReceipt,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{}, err
	}
	resolverK, err := newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
		clusterControl,
		targetReceipt,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{}, err
	}
	return schema56PostgresClusterAdmissionFencePostgresDependenciesCandidate{
		input: schema56PostgresClusterAdmissionFenceInput{
			TargetConnectionFenceReceipt: targetReceipt,
		},
		executor:  executor,
		resolverA: resolverA,
		resolverK: resolverK,
	}, nil
}

func newSchema56PostgresClusterAdmissionFencePostgresExecutorCandidate(
	session *schema56OwnedPostgresControlSession,
	targetReceipt schema56DatabaseConnectionFenceReceipt,
) (*schema56PostgresClusterAdmissionFencePostgresExecutorCandidate, error) {
	if session == nil || session.connection == nil ||
		session.identity.Name != postgresControlSessionPreflightControlB ||
		session.identity != targetReceipt.preflightControlB ||
		schema56DatabaseConnectionFenceValidateReceipt(targetReceipt) != nil {
		return nil, errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	return &schema56PostgresClusterAdmissionFencePostgresExecutorCandidate{
		session: session,
		receipt: targetReceipt,
	}, nil
}

func newSchema56PostgresClusterAdmissionFencePostgresResolverCandidate(
	session *schema56OwnedPostgresControlSession,
	targetReceipt schema56DatabaseConnectionFenceReceipt,
) (*schema56PostgresClusterAdmissionFencePostgresResolverCandidate, error) {
	if session == nil || session.connection == nil ||
		schema56DatabaseConnectionFenceValidateReceipt(targetReceipt) != nil ||
		(session.identity.Name != postgresControlSessionPreflightControlA &&
			session.identity.Name != postgresControlSessionClusterControl) {
		return nil, errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	expected := targetReceipt.preflightControlA
	if session.identity.Name == postgresControlSessionClusterControl {
		expected = targetReceipt.clusterControlIdentity
	}
	if session.identity != expected {
		return nil, errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	return &schema56PostgresClusterAdmissionFencePostgresResolverCandidate{
		session: session,
		receipt: targetReceipt,
	}, nil
}

func (executor *schema56PostgresClusterAdmissionFencePostgresExecutorCandidate) ObserveClusterAdmissionFenceReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || query != schema56PostgresClusterAdmissionFenceRosterSQL {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if executor.observed || executor.executed {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	executor.session.operationMu.Lock()
	observation, err := schema56PostgresClusterAdmissionFenceScanPostgresCandidate(
		ctx,
		executor.session,
		query,
	)
	executor.session.operationMu.Unlock()
	if err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	preRoster, err := schema56PostgresClusterAdmissionFenceValidatePreObservation(
		executor.receipt,
		observation,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	executor.preRoster = append(
		[]schema56PostgresClusterAdmissionFenceDatabaseRow(nil),
		preRoster...,
	)
	executor.observed = true
	return observation, nil
}

func (executor *schema56PostgresClusterAdmissionFencePostgresExecutorCandidate) ExecuteAtomicClusterAdmissionFence(
	ctx context.Context,
	mutation schema56PostgresClusterAdmissionFenceAtomicMutation,
) error {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if !executor.observed || executor.executed || len(executor.preRoster) != 4 {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	expected := schema56PostgresClusterAdmissionFenceBuildMutation(
		executor.receipt,
		executor.preRoster,
	)
	if expected.factsSHA256 == ([sha256.Size]byte{}) || !reflect.DeepEqual(mutation, expected) {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	// A failed or ambiguous transaction attempt makes this executor terminal.
	executor.executed = true
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	transaction, err := executor.session.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: false},
	)
	if err != nil {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
		}
	}()
	var transactionReadOnly, synchronousCommit string
	if transaction.QueryRowContext(
		ctx,
		schema56PostgresClusterAdmissionFenceTransactionReadinessSQL,
	).Scan(&transactionReadOnly, &synchronousCommit) != nil ||
		transactionReadOnly != "off" || synchronousCommit != "on" {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	for _, statement := range expected.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			return errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
	}
	if transaction.Commit() != nil {
		return errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	committed = true
	return nil
}

func (resolver *schema56PostgresClusterAdmissionFencePostgresResolverCandidate) ResolveFreshClusterAdmissionFenceTruth(
	ctx context.Context,
	plan schema56PostgresClusterAdmissionFenceTruthPlan,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if resolver == nil || resolver.session == nil || resolver.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || plan.query != schema56PostgresClusterAdmissionFenceRosterSQL ||
		plan.factsSHA256 == ([sha256.Size]byte{}) || len(plan.expected) != 4 ||
		plan.factsSHA256 != schema56PostgresClusterAdmissionFenceTruthPlanHash(resolver.receipt, plan) {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	canonical, err := schema56PostgresClusterAdmissionFenceCanonicalRoster(
		resolver.receipt,
		plan.expected,
		true,
	)
	if err != nil || !schema56PostgresClusterAdmissionFenceSameRows(canonical, plan.expected) {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	resolver.session.operationMu.Lock()
	defer resolver.session.operationMu.Unlock()
	observation, err := schema56PostgresClusterAdmissionFenceScanPostgresCandidate(
		ctx,
		resolver.session,
		plan.query,
	)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	return observation, nil
}

func schema56PostgresClusterAdmissionFenceScanPostgresCandidate(
	ctx context.Context,
	session *schema56OwnedPostgresControlSession,
	query string,
) (schema56PostgresClusterAdmissionFenceObservation, error) {
	if ctx == nil || ctx.Err() != nil || session == nil || session.connection == nil ||
		query != schema56PostgresClusterAdmissionFenceRosterSQL {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	rows, err := session.connection.QueryContext(ctx, query)
	if err != nil {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	defer rows.Close()
	var observation schema56PostgresClusterAdmissionFenceObservation
	for rows.Next() {
		var (
			pidRaw, controlDatabaseOIDRaw, serverVersionRaw, databaseOIDRaw int64
			backendStart, observedAt                                        time.Time
			applicationName, sessionUser, currentUser                       string
			controlDatabaseName, clusterSystemID                            string
			transactionIsolation, synchronousCommit                         string
			databaseName, databaseOwner                                     string
			inRecovery, transactionReadOnly                                 bool
			allowConnections, isTemplate                                    bool
		)
		if rows.Scan(
			&pidRaw,
			&backendStart,
			&applicationName,
			&sessionUser,
			&currentUser,
			&controlDatabaseOIDRaw,
			&controlDatabaseName,
			&clusterSystemID,
			&serverVersionRaw,
			&inRecovery,
			&transactionIsolation,
			&transactionReadOnly,
			&synchronousCommit,
			&observedAt,
			&databaseOIDRaw,
			&databaseName,
			&databaseOwner,
			&allowConnections,
			&isTemplate,
		) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 ||
			controlDatabaseOIDRaw <= 0 || controlDatabaseOIDRaw > 1<<32-1 ||
			databaseOIDRaw <= 0 || databaseOIDRaw > 1<<32-1 ||
			serverVersionRaw <= 0 || serverVersionRaw > 1<<32-1 {
			return schema56PostgresClusterAdmissionFenceObservation{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		identity := postgresControlSessionIdentity{
			Name: session.identity.Name, PID: int32(pidRaw), BackendStart: backendStart,
			ApplicationName: applicationName, SessionUser: sessionUser, CurrentUser: currentUser,
			DatabaseOID: uint32(controlDatabaseOIDRaw), DatabaseName: controlDatabaseName,
			ClusterSystemIdentifier: clusterSystemID,
		}
		readiness := schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverVersionRaw), InRecovery: inRecovery,
			TransactionIsolation: transactionIsolation, TransactionReadOnly: transactionReadOnly,
			SynchronousCommit: synchronousCommit,
		}
		if identity != session.identity {
			return schema56PostgresClusterAdmissionFenceObservation{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		if len(observation.Rows) == 0 {
			observation.ControlIdentity = identity
			observation.Readiness = readiness
			observation.ObservedAt = observedAt
			observation.ClusterSystemIdentifier = clusterSystemID
		} else if observation.ControlIdentity != identity ||
			observation.Readiness != readiness ||
			!observation.ObservedAt.Equal(observedAt) ||
			observation.ClusterSystemIdentifier != clusterSystemID {
			return schema56PostgresClusterAdmissionFenceObservation{},
				errSchema56PostgresClusterAdmissionFencePostgresCandidate
		}
		observation.Rows = append(
			observation.Rows,
			schema56PostgresClusterAdmissionFenceDatabaseRow{
				DatabaseOID: uint32(databaseOIDRaw), DatabaseName: databaseName,
				DatabaseOwner: databaseOwner, AllowConnections: allowConnections,
				IsTemplate: isTemplate,
			},
		)
	}
	if rows.Err() != nil || len(observation.Rows) == 0 {
		return schema56PostgresClusterAdmissionFenceObservation{},
			errSchema56PostgresClusterAdmissionFencePostgresCandidate
	}
	return observation, nil
}
