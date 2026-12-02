package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"reflect"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

var errSchema56PostgresRoleACLFencePostgresCandidate = errors.New(
	"schema56 PostgreSQL role ACL fence adapter candidate refused",
)

const schema56PostgresRoleACLFenceTransactionReadinessCandidateSQL = `
SELECT pg_catalog.current_setting('transaction_isolation')::text,
	pg_catalog.current_setting('transaction_read_only')::text,
	pg_catalog.current_setting('synchronous_commit')::text`

type schema56PostgresRoleACLFencePostgresDependenciesCandidate struct {
	input     schema56PostgresRoleACLFenceInput
	executor  schema56PostgresRoleACLFenceExecutor
	resolverA schema56PostgresRoleACLFenceFreshTruthResolver
	resolverB schema56PostgresRoleACLFenceFreshTruthResolver
}

type schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate struct {
	capabilities schema56ProtectedPostgresControlSessionCapabilitySet
	cluster      *schema56OwnedPostgresControlSession
	expected     [3]postgresControlSessionIdentity
	mu           sync.Mutex
}

type schema56PostgresRoleACLFencePostgresExecutorCandidate struct {
	session   *schema56OwnedPostgresControlSession
	input     schema56PostgresRoleACLFenceInput
	guard     *schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate
	mu        sync.Mutex
	attempted bool
}

type schema56PostgresRoleACLFencePostgresResolverCandidate struct {
	session *schema56OwnedPostgresControlSession
	input   schema56PostgresRoleACLFenceInput
	guard   *schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate
}

var _ schema56PostgresRoleACLFenceExecutor = (*schema56PostgresRoleACLFencePostgresExecutorCandidate)(nil)
var _ schema56PostgresRoleACLFenceFreshTruthResolver = (*schema56PostgresRoleACLFencePostgresResolverCandidate)(nil)

// newSchema56PostgresRoleACLFencePostgresDependenciesCandidate binds the
// fourth-stage PostgreSQL mechanics only to the code-owned classifier receipt,
// the complete known-committed receipt chain, a live phase capability pair and
// the exact five-session control plane. It accepts no caller role roster,
// graph digest, SQL, connection, executor or resolver.
func newSchema56PostgresRoleACLFencePostgresDependenciesCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	connection schema56DatabaseConnectionFenceReceipt,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
	classifier schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) (schema56PostgresRoleACLFencePostgresDependenciesCandidate, error) {
	refused := schema56PostgresRoleACLFencePostgresDependenciesCandidate{}
	if ctx == nil || ctx.Err() != nil || plane == nil ||
		schema56DatabaseConnectionFenceValidateReceipt(connection) != nil ||
		schema56PostgresClusterAdmissionFenceValidateReceipt(cluster) != nil ||
		schema56PostgresClusterBackendDrainValidateReceipt(drain) != nil ||
		schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(classifier) != nil ||
		cluster.targetConnectionFenceReceipt.factsSHA256 != connection.factsSHA256 ||
		drain.clusterAdmissionFenceReceipt.factsSHA256 != cluster.factsSHA256 ||
		classifier.clusterDrainSHA256 != drain.factsSHA256 ||
		classifier.targetDatabaseOID != connection.targetDatabaseOID ||
		classifier.targetDatabaseName != connection.targetDatabaseName ||
		classifier.clusterSystemIdentifier != connection.clusterSystemIdentifier ||
		classifier.exactRosterSHA256 != schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster) ||
		classifier.controlSessionsSHA256 != schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(drain.allowlistedSessions) {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	capabilities, err := schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if err != nil || len(capabilities.capabilities) != 2 {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	outerCapability, outerOK := capabilities.capability(postgresControlSessionOuterOperationLock)
	migrationCapability, migrationOK := capabilities.capability(postgresControlSessionMigrationDriver)
	if !outerOK || !migrationOK || outerCapability == nil || migrationCapability == nil ||
		outerCapability.phaseLease == nil || outerCapability.phaseLease != migrationCapability.phaseLease ||
		!outerCapability.phaseLease.active.Load() || outerCapability.clusterBackendDrainLiveFn == nil ||
		migrationCapability.clusterBackendDrainLiveFn == nil ||
		outerCapability.expectedIdentity != drain.outerOperationLock ||
		migrationCapability.expectedIdentity != drain.migrationDriver {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}

	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt:                  connection,
		ClusterBackendDrainSHA256:               drain.factsSHA256,
		TargetDatabaseOID:                       connection.targetDatabaseOID,
		TargetDatabaseName:                      connection.targetDatabaseName,
		TargetDatabaseOwner:                     connection.targetDatabaseOwner,
		ClusterSystemIdentifier:                 connection.clusterSystemIdentifier,
		PreflightControlA:                       connection.preflightControlA,
		PreflightControlB:                       connection.preflightControlB,
		OuterOperationLock:                      drain.outerOperationLock,
		MigrationDriver:                         drain.migrationDriver,
		ClusterControl:                          connection.clusterControlIdentity,
		MigrationOwner:                          classifier.migrationOwner,
		IsolatedObjectOwners:                    append([]schema56PostgresRoleACLFenceRoleBinding(nil), classifier.isolatedObjectOwners...),
		WriterCapabilities:                      append([]schema56PostgresRoleACLFenceRoleBinding(nil), classifier.writerCapabilities...),
		WriterLogins:                            append([]schema56PostgresRoleACLFenceRoleBinding(nil), classifier.writerLogins...),
		DirectACLGrantees:                       append([]schema56PostgresRoleACLFenceRoleBinding(nil), classifier.directACLGrantees...),
		ClassifierManifestSHA256:                classifier.policyManifestSHA256,
		ClassifierReceiptSHA256:                 classifier.factsSHA256,
		ExpectedStoppedAuthorizationGraphRows:   classifier.expectedStoppedAuthorizationGraphRows,
		ExpectedStoppedAuthorizationGraphSHA256: classifier.expectedStoppedAuthorizationGraphSHA256,
	}
	input, err = schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}

	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || plane.target.DatabaseOID != input.TargetDatabaseOID ||
		plane.target.DatabaseName != input.TargetDatabaseName ||
		plane.target.ClusterSystemIdentifier != input.ClusterSystemIdentifier {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	owned := make(map[postgresControlSessionName]*schema56OwnedPostgresControlSession, 3)
	for _, session := range plane.sessions {
		if session == nil || session.connection == nil || owned[session.identity.Name] != nil {
			return refused, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		owned[session.identity.Name] = session
	}
	controlA := owned[postgresControlSessionPreflightControlA]
	controlB := owned[postgresControlSessionPreflightControlB]
	clusterControl := owned[postgresControlSessionClusterControl]
	if controlA == nil || controlB == nil || clusterControl == nil ||
		controlA.identity != input.PreflightControlA ||
		controlB.identity != input.PreflightControlB ||
		clusterControl.identity != input.ClusterControl {
		return refused, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	guard := &schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate{
		capabilities: capabilities,
		cluster:      clusterControl,
		expected: [3]postgresControlSessionIdentity{
			input.OuterOperationLock,
			input.MigrationDriver,
			input.ClusterControl,
		},
	}
	return schema56PostgresRoleACLFencePostgresDependenciesCandidate{
		input: input,
		executor: &schema56PostgresRoleACLFencePostgresExecutorCandidate{
			session: controlB, input: input, guard: guard,
		},
		resolverA: &schema56PostgresRoleACLFencePostgresResolverCandidate{
			session: controlA, input: input, guard: guard,
		},
		resolverB: &schema56PostgresRoleACLFencePostgresResolverCandidate{
			session: controlB, input: input, guard: guard,
		},
	}, nil
}

func (guard *schema56PostgresRoleACLFencePostgresAuthorityGuardCandidate) reattest(ctx context.Context) error {
	if guard == nil || ctx == nil || ctx.Err() != nil || guard.cluster == nil ||
		guard.cluster.connection == nil {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	guard.mu.Lock()
	defer guard.mu.Unlock()
	for index, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		capability, ok := guard.capabilities.capability(name)
		if !ok || capability == nil || capability.clusterBackendDrainLiveFn == nil {
			return errSchema56PostgresRoleACLFencePostgresCandidate
		}
		live, err := capability.clusterBackendDrainLiveFn(ctx)
		if err != nil || live.Identity != guard.expected[index] {
			return errSchema56PostgresRoleACLFencePostgresCandidate
		}
	}
	guard.cluster.operationMu.Lock()
	live, err := executeSchema56PostgresClusterBackendDrainLiveCandidate(
		ctx,
		postgresControlSessionClusterControl,
		func(queryCtx context.Context, statement string, arguments ...any) postgresIdentityRow {
			return guard.cluster.connection.QueryRowContext(queryCtx, statement, arguments...)
		},
	)
	guard.cluster.operationMu.Unlock()
	if err != nil || live.Identity != guard.expected[2] {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return nil
}

func (executor *schema56PostgresRoleACLFencePostgresExecutorCandidate) ObserveRoleACLControlReadiness(
	ctx context.Context,
	query string,
) (schema56PostgresRoleACLFenceControlObservation, error) {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || query != schema56PostgresRoleACLFenceControlReadinessSQL ||
		executor.guard == nil || executor.guard.reattest(ctx) != nil {
		return schema56PostgresRoleACLFenceControlObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	return schema56PostgresRoleACLFenceReadinessPostgresCandidate(ctx, executor.session, query)
}

func (executor *schema56PostgresRoleACLFencePostgresExecutorCandidate) ExecuteAtomicRoleACLFence(
	ctx context.Context,
	mutation schema56PostgresRoleACLFenceAtomicMutation,
) error {
	if executor == nil || executor.session == nil || executor.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || executor.guard == nil {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if executor.attempted || executor.guard.reattest(ctx) != nil {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	expected, err := schema56PostgresRoleACLFenceBuildMutation(executor.input)
	if err != nil || !reflect.DeepEqual(mutation, expected) ||
		!expected.requireSingleTransaction || !expected.requireSynchronousCommit ||
		expected.factsSHA256 == ([sha256.Size]byte{}) || len(expected.statements) == 0 {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	// Any transaction attempt is terminal, including an unknown BEGIN/COMMIT.
	executor.attempted = true
	executor.session.operationMu.Lock()
	defer executor.session.operationMu.Unlock()
	transaction, err := executor.session.connection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: false},
	)
	if err != nil {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
		}
	}()
	var isolation, readOnly, synchronous string
	if transaction.QueryRowContext(
		ctx,
		schema56PostgresRoleACLFenceTransactionReadinessCandidateSQL,
	).Scan(&isolation, &readOnly, &synchronous) != nil ||
		isolation != "read committed" || readOnly != "off" || synchronous != "on" {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	for _, statement := range expected.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			return errSchema56PostgresRoleACLFencePostgresCandidate
		}
	}
	if transaction.Commit() != nil {
		return errSchema56PostgresRoleACLFencePostgresCandidate
	}
	committed = true
	return nil
}

func (resolver *schema56PostgresRoleACLFencePostgresResolverCandidate) ResolveFreshRoleACLFenceTruth(
	ctx context.Context,
	plan schema56PostgresRoleACLFenceTruthPlan,
) (schema56PostgresRoleACLFenceTruthObservation, error) {
	if resolver == nil || resolver.session == nil || resolver.session.connection == nil ||
		ctx == nil || ctx.Err() != nil || resolver.guard == nil || resolver.guard.reattest(ctx) != nil {
		return schema56PostgresRoleACLFenceTruthObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	expected, err := schema56PostgresRoleACLFenceBuildTruthPlan(resolver.input)
	if err != nil || !reflect.DeepEqual(plan, expected) || expected.factsSHA256 == ([sha256.Size]byte{}) {
		return schema56PostgresRoleACLFenceTruthObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	resolver.session.operationMu.Lock()
	observation, err := schema56PostgresRoleACLFenceResolvePostgresCandidate(
		ctx,
		resolver.session,
		expected,
	)
	resolver.session.operationMu.Unlock()
	if err != nil || resolver.guard.reattest(ctx) != nil {
		return schema56PostgresRoleACLFenceTruthObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return observation, nil
}

func schema56PostgresRoleACLFenceReadinessPostgresCandidate(
	ctx context.Context,
	session *schema56OwnedPostgresControlSession,
	query string,
) (schema56PostgresRoleACLFenceControlObservation, error) {
	var (
		pidRaw, databaseOIDRaw, serverRaw                       int64
		backendStart, observedAt                                time.Time
		applicationName, sessionUser, currentUser, databaseName string
		systemID, isolation, synchronous                        string
		inRecovery, readOnly                                    bool
	)
	if session.connection.QueryRowContext(ctx, query).Scan(
		&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
		&databaseOIDRaw, &databaseName, &systemID, &serverRaw, &inRecovery,
		&isolation, &readOnly, &synchronous, &observedAt,
	) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
		databaseOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 {
		return schema56PostgresRoleACLFenceControlObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	identity := postgresControlSessionIdentity{
		Name: session.identity.Name, PID: int32(pidRaw), BackendStart: backendStart,
		ApplicationName: applicationName, SessionUser: sessionUser, CurrentUser: currentUser,
		DatabaseOID: uint32(databaseOIDRaw), DatabaseName: databaseName,
		ClusterSystemIdentifier: systemID,
	}
	if identity != session.identity {
		return schema56PostgresRoleACLFenceControlObservation{},
			errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return schema56PostgresRoleACLFenceControlObservation{
		Identity: identity,
		Readiness: schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverRaw), InRecovery: inRecovery,
			TransactionIsolation: isolation, TransactionReadOnly: readOnly,
			SynchronousCommit: synchronous,
		},
		ObservedAt: observedAt,
	}, nil
}

func schema56PostgresRoleACLFenceResolvePostgresCandidate(
	ctx context.Context,
	session *schema56OwnedPostgresControlSession,
	plan schema56PostgresRoleACLFenceTruthPlan,
) (observation schema56PostgresRoleACLFenceTruthObservation, resultErr error) {
	transaction, err := session.connection.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return observation, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	finished := false
	defer func() {
		if !finished {
			_ = transaction.Rollback()
		}
	}()
	var isolation, readOnly, synchronous string
	if transaction.QueryRowContext(
		ctx,
		schema56PostgresRoleACLFenceTransactionReadinessCandidateSQL,
	).Scan(&isolation, &readOnly, &synchronous) != nil ||
		isolation != "repeatable read" || readOnly != "on" || synchronous != "on" {
		return observation, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	var snapshotBefore string
	if transaction.QueryRowContext(ctx, plan.snapshotSQL).Scan(&snapshotBefore) != nil {
		return observation, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	authorityBefore, err := schema56PostgresRoleACLFenceReadAuthorityPostgresCandidate(ctx, transaction, plan.authoritySessionSQL)
	if err != nil {
		return observation, err
	}
	target, err := schema56PostgresRoleACLFenceReadTargetPostgresCandidate(ctx, transaction, session.identity.Name, plan)
	if err != nil {
		return observation, err
	}
	roles, err := schema56PostgresRoleACLFenceReadRolesPostgresCandidate(ctx, transaction, plan.roleTruthSQL)
	if err != nil {
		return observation, err
	}
	graphRows, graphSHA256, err := schema56PostgresRoleACLFenceReadAuthorizationPostgresCandidate(ctx, transaction, plan.authorizationSQL)
	if err != nil {
		return observation, err
	}
	authorityAfter, err := schema56PostgresRoleACLFenceReadAuthorityPostgresCandidate(ctx, transaction, plan.authoritySessionSQL)
	if err != nil {
		return observation, err
	}
	var snapshotAfter string
	if transaction.QueryRowContext(ctx, plan.snapshotSQL).Scan(&snapshotAfter) != nil ||
		snapshotBefore == "" || snapshotBefore != snapshotAfter {
		return observation, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	if transaction.Commit() != nil {
		return observation, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	finished = true
	return schema56PostgresRoleACLFenceTruthObservation{
		ControlIdentity: target.ControlIdentity, Readiness: target.Readiness,
		ObservedAt: target.ObservedAt, SnapshotBefore: snapshotBefore, SnapshotAfter: snapshotAfter,
		TargetRows: target.Rows, Roles: roles,
		MigrationAuthoritySessionsBefore: authorityBefore,
		MigrationAuthoritySessionsAfter:  authorityAfter,
		AuthorizationGraphCanonical:      true, AuthorizationGraphRows: graphRows,
		AuthorizationGraphSHA256: graphSHA256,
	}, nil
}

func schema56PostgresRoleACLFenceReadTargetPostgresCandidate(
	ctx context.Context,
	transaction *sql.Tx,
	name postgresControlSessionName,
	plan schema56PostgresRoleACLFenceTruthPlan,
) (schema56DatabaseConnectionFenceTruthObservation, error) {
	rows, err := transaction.QueryContext(
		ctx,
		plan.targetTruthSQL,
		int64(plan.targetDatabaseOID),
		plan.targetDatabaseName,
	)
	if err != nil {
		return schema56DatabaseConnectionFenceTruthObservation{}, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	defer rows.Close()
	var observation schema56DatabaseConnectionFenceTruthObservation
	for rows.Next() {
		var (
			pidRaw, controlOIDRaw, serverRaw, targetOIDRaw int64
			backendStart, observedAt                       time.Time
			applicationName, sessionUser, currentUser      string
			controlName, systemID, isolation, synchronous  string
			targetName, targetOwner                        string
			inRecovery, readOnly, allowConnections         bool
			isTemplate                                     bool
		)
		if rows.Scan(
			&pidRaw, &backendStart, &applicationName, &sessionUser, &currentUser,
			&controlOIDRaw, &controlName, &systemID, &serverRaw, &inRecovery,
			&isolation, &readOnly, &synchronous, &observedAt, &targetOIDRaw,
			&targetName, &targetOwner, &allowConnections, &isTemplate,
		) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || controlOIDRaw <= 0 ||
			controlOIDRaw > 1<<32-1 || serverRaw <= 0 || serverRaw > 1<<32-1 ||
			targetOIDRaw <= 0 || targetOIDRaw > 1<<32-1 {
			return schema56DatabaseConnectionFenceTruthObservation{}, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		identity := postgresControlSessionIdentity{
			Name: name, PID: int32(pidRaw), BackendStart: backendStart,
			ApplicationName: applicationName, SessionUser: sessionUser, CurrentUser: currentUser,
			DatabaseOID: uint32(controlOIDRaw), DatabaseName: controlName,
			ClusterSystemIdentifier: systemID,
		}
		readiness := schema56DatabaseConnectionFenceSessionReadiness{
			ServerVersionNumber: uint32(serverRaw), InRecovery: inRecovery,
			TransactionIsolation: isolation, TransactionReadOnly: readOnly,
			SynchronousCommit: synchronous,
		}
		if len(observation.Rows) == 0 {
			observation.ControlIdentity = identity
			observation.Readiness = readiness
			observation.ObservedAt = observedAt
		} else if observation.ControlIdentity != identity || observation.Readiness != readiness ||
			!observation.ObservedAt.Equal(observedAt) {
			return schema56DatabaseConnectionFenceTruthObservation{}, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		observation.Rows = append(observation.Rows, schema56DatabaseConnectionFenceTruthRow{
			DatabaseOID: uint32(targetOIDRaw), DatabaseName: targetName,
			DatabaseOwner: targetOwner, AllowConnections: allowConnections,
			IsTemplate: isTemplate, ClusterSystemIdentifier: systemID,
		})
	}
	if rows.Err() != nil || len(observation.Rows) == 0 {
		return schema56DatabaseConnectionFenceTruthObservation{}, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return observation, nil
}

func schema56PostgresRoleACLFenceReadRolesPostgresCandidate(
	ctx context.Context,
	transaction *sql.Tx,
	query string,
) ([]schema56PostgresRoleACLFenceRoleTruthRow, error) {
	rows, err := transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	defer rows.Close()
	result := make([]schema56PostgresRoleACLFenceRoleTruthRow, 0, 32)
	for rows.Next() {
		var row schema56PostgresRoleACLFenceRoleTruthRow
		var classRaw, expectedOIDRaw, roleOIDRaw, connectionRaw int64
		if rows.Scan(
			&classRaw, &row.ExpectedName, &expectedOIDRaw, &row.MatchCount,
			&row.RoleName, &roleOIDRaw, &row.CanLogin, &row.IsSuperuser,
			&row.CanCreateRole, &row.CanCreateDB, &row.CanReplicate, &row.CanBypassRLS,
			&row.Inherit, &connectionRaw, &row.ValidUntilInfinity,
			&row.GlobalSettingCount, &row.TargetDatabaseSettingCount, &row.OtherDatabaseSettingCount,
		) != nil || classRaw <= 0 || classRaw > int64(schema56PostgresRoleACLFenceDirectACLGrantee) ||
			expectedOIDRaw <= 0 || expectedOIDRaw > 1<<32-1 || roleOIDRaw < 0 ||
			roleOIDRaw > 1<<32-1 || connectionRaw < -1<<31 || connectionRaw > 1<<31-1 {
			return nil, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		row.Class = schema56PostgresRoleACLFenceRoleClass(classRaw)
		row.ExpectedOID = uint32(expectedOIDRaw)
		row.RoleOID = uint32(roleOIDRaw)
		row.ConnectionLimit = int32(connectionRaw)
		result = append(result, row)
	}
	if rows.Err() != nil {
		return nil, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return result, nil
}

func schema56PostgresRoleACLFenceReadAuthorizationPostgresCandidate(
	ctx context.Context,
	transaction *sql.Tx,
	query string,
) (uint64, [sha256.Size]byte, error) {
	rows, err := transaction.QueryContext(ctx, query)
	if err != nil {
		return 0, [sha256.Size]byte{}, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	defer rows.Close()
	canonical := make([][]string, 0, 4096)
	for rows.Next() {
		var row string
		if rows.Scan(&row) != nil || row == "" || !utf8.ValidString(row) {
			return 0, [sha256.Size]byte{}, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		canonical = append(canonical, []string{row})
	}
	if rows.Err() != nil {
		return 0, [sha256.Size]byte{}, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	return uint64(len(canonical)), schema56CanonicalRowsSHA256(canonical), nil
}

func schema56PostgresRoleACLFenceReadAuthorityPostgresCandidate(
	ctx context.Context,
	transaction *sql.Tx,
	query string,
) ([]schema56PostgresRoleACLFenceAuthoritySessionTruthRow, error) {
	rows, err := transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	defer rows.Close()
	result := make([]schema56PostgresRoleACLFenceAuthoritySessionTruthRow, 0, 5)
	for rows.Next() {
		var row schema56PostgresRoleACLFenceAuthoritySessionTruthRow
		var pidRaw, databaseOIDRaw int64
		if rows.Scan(
			&row.SlotName, &row.Matched, &pidRaw, &row.BackendStart,
			&row.ApplicationName, &row.SessionUser, &databaseOIDRaw,
			&row.DatabaseName, &row.ClusterSystemIdentifier,
		) != nil || pidRaw <= 0 || pidRaw > 1<<31-1 || databaseOIDRaw <= 0 ||
			databaseOIDRaw > 1<<32-1 || row.BackendStart.IsZero() ||
			!validPostgresSystemIdentifier(row.ClusterSystemIdentifier) {
			return nil, errSchema56PostgresRoleACLFencePostgresCandidate
		}
		row.PID = int32(pidRaw)
		row.DatabaseOID = uint32(databaseOIDRaw)
		result = append(result, row)
	}
	if rows.Err() != nil {
		return nil, errSchema56PostgresRoleACLFencePostgresCandidate
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SlotName != result[j].SlotName {
			return result[i].SlotName < result[j].SlotName
		}
		if result[i].PID != result[j].PID {
			return result[i].PID < result[j].PID
		}
		return result[i].BackendStart.Before(result[j].BackendStart)
	})
	return result, nil
}
