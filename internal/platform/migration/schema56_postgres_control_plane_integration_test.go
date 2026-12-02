package migration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestSchema56PostgresControlPlanePG16 is opt-in and read-only with respect to
// durable database state. It reserves five exact control/lock sessions but
// never invokes a Schema56 descriptor, migration, manifest, connection fence,
// or schema marker write.
func TestSchema56PostgresControlPlanePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_MIGRATION_POSTGRES_URL")
	if databaseURL == "" {
		databaseURL = os.Getenv("W2CPAY_POSTGRES16_TEST_DATABASE_URL")
	}
	if databaseURL == "" {
		databaseURL = os.Getenv("W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL")
	}
	if databaseURL == "" {
		t.Skip("Schema56 PostgreSQL control-plane integration URL is not configured")
	}
	controlDatabase := os.Getenv("W2CPAY_SCHEMA56_CONTROL_DATABASE")
	if controlDatabase == "" {
		controlDatabase = "postgres"
	}
	parsed, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal("parse opt-in PostgreSQL fixture configuration")
	}
	if parsed.Database == controlDatabase {
		t.Skip("control database must differ from the target fixture database")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	outerPool, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := outerPool.Close(); closeErr != nil {
			t.Errorf("close outer fixture pool: %v", closeErr)
		}
	}()
	if err := outerPool.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var serverVersionNumber int
	if err := outerPool.QueryRowContext(
		ctx,
		`SELECT current_setting('server_version_num')::integer`,
	).Scan(&serverVersionNumber); err != nil {
		t.Fatal(err)
	}
	if serverVersionNumber/10_000 != 16 {
		t.Fatalf("PostgreSQL server major = %d, want 16", serverVersionNumber/10_000)
	}
	baselineMarker, err := readSchemaMigrationMarker(ctx, outerPool)
	if err != nil {
		t.Fatalf("fixture marker precondition: %v", err)
	}
	if baselineMarker != (schemaMigrationMarker{Version: 55, Dirty: false}) {
		t.Fatalf("fixture marker = %+v, want clean v55", baselineMarker)
	}
	defer func() {
		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer verifyCancel()
		finalMarker, markerErr := readSchemaMigrationMarker(verifyCtx, outerPool)
		if markerErr != nil {
			t.Errorf("fixture marker postcondition: %v", markerErr)
			return
		}
		if finalMarker != baselineMarker {
			t.Errorf("schema marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
		}
	}()

	outerConnection, err := outerPool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	outerTransaction, err := outerConnection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		_ = outerConnection.Close()
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := outerTransaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback outer lock transaction: %v", rollbackErr)
		}
		if closeErr := outerConnection.Close(); closeErr != nil {
			t.Errorf("close outer lock connection: %v", closeErr)
		}
	}()
	for _, statement := range schema56ProtectedOuterOperationLockStatements(true) {
		if _, err := outerTransaction.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := outerTransaction.ExecContext(
		ctx,
		`SELECT pg_catalog.pg_advisory_xact_lock($1)`,
		migrationOperationLockKey,
	); err != nil {
		t.Fatal(err)
	}
	outerQueryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return outerTransaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	if err := configurePostgresControlSessionApplicationName(
		ctx,
		postgresControlSessionOuterOperationLock,
		true,
		outerQueryRow,
	); err != nil {
		t.Fatal(err)
	}
	outerIdentity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionOuterOperationLock,
		outerQueryRow,
	)
	if err != nil {
		t.Fatal(err)
	}
	outerCapability, err := newSchema56OuterOperationLockSessionCapability(
		outerTransaction,
		outerIdentity,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer outerCapability.revoke()
	capabilityCtx, err :=
		contextWithSchema56ProtectedPostgresControlSessionCapabilities(
			ctx,
			outerCapability,
		)
	if err != nil {
		t.Fatal(err)
	}

	rawDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	driver, ok := rawDriver.(*boundedPostgresLockDriver)
	if !ok {
		t.Fatalf("bounded driver type = %T", rawDriver)
	}
	driver.wait = 3 * time.Second
	driver.poll = 10 * time.Millisecond
	defer func() {
		if closeErr := driver.Close(); closeErr != nil {
			t.Errorf("close migration driver: %v", closeErr)
		}
	}()
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlockErr := driver.Unlock(); unlockErr != nil &&
			!errors.Is(unlockErr, ErrMigrationDriverClosed) {
			t.Errorf("unlock migration driver: %v", unlockErr)
		}
	}()
	// Exercise production ordering: protected binding immediately follows Lock
	// and must configure the migration-driver application_name itself.
	protectedCtx, err := protectedMigrationControlSessionContext(
		capabilityCtx,
		outerIdentity,
		driver,
	)
	if err != nil {
		t.Fatal(err)
	}
	migrationIdentity, err := driver.migrationDriverControlSessionIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}

	plane, err := newSchema56PostgresControlPlane(
		protectedCtx,
		schema56PostgresControlPlaneConfig{
			TargetDatabaseDSN:      databaseURL,
			ClusterControlDatabase: controlDatabase,
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	planeClosed := false
	defer func() {
		if !planeClosed {
			if closeErr := plane.Close(); closeErr != nil {
				t.Errorf("close Schema56 control plane: %v", closeErr)
			}
		}
	}()

	if _, err := outerTransaction.ExecContext(
		ctx,
		`SELECT pg_catalog.pg_stat_clear_snapshot()`,
	); err != nil {
		t.Fatal(err)
	}
	snapshot, err := plane.identitySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		snapshot,
		outerIdentity,
		controlDatabase,
		schema56PostgresExpectedMigrationRole,
	); err != nil {
		t.Fatal(err)
	}
	if outerIdentity.SessionUser != parsed.User ||
		outerIdentity.CurrentUser != parsed.User ||
		migrationIdentity.SessionUser != parsed.User ||
		migrationIdentity.CurrentUser != parsed.User ||
		parsed.User != schema56PostgresExpectedMigrationRole {
		t.Fatalf(
			"lock roles = (%q,%q), want %q",
			outerIdentity.SessionUser,
			migrationIdentity.SessionUser,
			parsed.User,
		)
	}

	for _, session := range plane.sessions {
		if session == nil || session.pool == nil || session.connection == nil {
			t.Fatal("control plane did not retain an owned pool and reserved connection")
		}
		stats := session.pool.Stats()
		if stats.MaxOpenConnections != 1 || stats.OpenConnections != 1 ||
			stats.InUse != 1 {
			t.Fatalf("owned session pool stats = %+v", stats)
		}
		var (
			defaultTransactionIsolation string
			transactionIsolation        string
			maxParallelWorkersPerGather int
			synchronousCommit           string
		)
		if err := session.connection.QueryRowContext(ctx, `
SELECT
	current_setting('default_transaction_isolation')::text,
	current_setting('transaction_isolation')::text,
	current_setting('max_parallel_workers_per_gather')::integer,
	current_setting('synchronous_commit')::text`).Scan(
			&defaultTransactionIsolation,
			&transactionIsolation,
			&maxParallelWorkersPerGather,
			&synchronousCommit,
		); err != nil {
			t.Fatal(err)
		}
		if defaultTransactionIsolation != "read committed" ||
			transactionIsolation != "read committed" ||
			maxParallelWorkersPerGather != 0 ||
			synchronousCommit != "on" {
			t.Fatalf(
				"owned session unsafe GUCs: default_isolation=%q isolation=%q max_parallel=%d sync_commit=%q",
				defaultTransactionIsolation,
				transactionIsolation,
				maxParallelWorkersPerGather,
				synchronousCommit,
			)
		}
		if session.attestation.SessionUser != parsed.User ||
			session.attestation.CurrentUser != parsed.User ||
			!session.attestation.DatabaseAllowsConnections ||
			session.attestation.DatabaseIsTemplate ||
			session.attestation.TargetDatabaseOID != int64(outerIdentity.DatabaseOID) ||
			session.attestation.TargetDatabaseName != outerIdentity.DatabaseName ||
			!session.attestation.TargetAllowsConnections ||
			session.attestation.TargetIsTemplate ||
			session.attestation.TargetDatabaseOwner != parsed.User ||
			!session.attestation.IsTargetDatabaseOwner ||
			!session.attestation.CanConnectTargetDatabase ||
			!session.attestation.CanCreateInTargetDatabase ||
			!session.attestation.CanCreateTemporaryInTarget ||
			session.attestation.InRecovery ||
			session.attestation.TransactionReadOnly ||
			session.attestation.DefaultTransactionIsolation != "read committed" ||
			session.attestation.TransactionIsolation != "read committed" ||
			session.attestation.MaxParallelWorkersPerGather != 0 ||
			session.attestation.SynchronousCommit != "on" ||
			session.attestation.ServerVersionNumber/10_000 != 16 {
			t.Fatalf("owned session attestation = %+v", session.attestation)
		}
		if session.identity.Name != postgresControlSessionClusterControl &&
			(session.attestation.CurrentDatabaseOwner != parsed.User ||
				!session.attestation.IsCurrentDatabaseOwner) {
			t.Fatalf("target control does not own target database: %+v", session.attestation)
		}
	}
	for _, identity := range snapshot.all() {
		assertSchema56PostgresControlSessionVisible(
			t,
			ctx,
			outerTransaction,
			identity,
		)
	}
	clusterIdentity, exists := snapshot.identity(postgresControlSessionClusterControl)
	if !exists || clusterIdentity.DatabaseName != controlDatabase ||
		clusterIdentity.DatabaseOID == outerIdentity.DatabaseOID {
		t.Fatalf("cluster-control identity = %+v", clusterIdentity)
	}

	ownedPIDs := make([]int32, 0, len(plane.sessions))
	for _, session := range plane.sessions {
		ownedPIDs = append(ownedPIDs, session.identity.PID)
	}
	if err := plane.Close(); err != nil {
		t.Fatal(err)
	}
	planeClosed = true
	if err := plane.Close(); err != nil {
		t.Fatalf("idempotent control-plane close: %v", err)
	}
	if _, err := plane.identitySnapshot(ctx); !errors.Is(
		err,
		ErrSchema56PostgresControlPlane,
	) {
		t.Fatalf("post-close identity snapshot error = %v", err)
	}
	if _, err := outerTransaction.ExecContext(
		ctx,
		`SELECT pg_catalog.pg_stat_clear_snapshot()`,
	); err != nil {
		t.Fatal(err)
	}
	for index, session := range plane.sessions {
		if stats := session.pool.Stats(); stats.OpenConnections != 0 || stats.InUse != 0 {
			t.Fatalf("closed owned pool %d stats = %+v", index, stats)
		}
	}
	for _, pid := range ownedPIDs {
		assertSchema56PostgresBackendGone(t, ctx, outerTransaction, pid)
	}
	markerWhileLocked, err := readSchemaMigrationMarkerFromQueryer(
		ctx,
		outerTransaction,
	)
	if err != nil {
		t.Fatal(err)
	}
	if markerWhileLocked != baselineMarker {
		t.Fatalf("schema marker changed while locked: before=%+v after=%+v", baselineMarker, markerWhileLocked)
	}
}

type schema56ControlPlaneSQLQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func assertSchema56PostgresControlSessionVisible(
	t *testing.T,
	ctx context.Context,
	queryer schema56ControlPlaneSQLQueryRower,
	identity postgresControlSessionIdentity,
) {
	t.Helper()
	var visible bool
	if err := queryer.QueryRowContext(ctx, `
WITH control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
)
SELECT EXISTS (
	SELECT 1
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN control
	WHERE activity.pid = $1
	  AND activity.backend_start = $2
	  AND activity.application_name = $3
	  AND activity.usename = $4
	  AND activity.datid::bigint = $5
	  AND activity.datname = $6
	  AND control.system_identifier = $7
)`,
		identity.PID,
		identity.BackendStart,
		identity.ApplicationName,
		identity.SessionUser,
		int64(identity.DatabaseOID),
		identity.DatabaseName,
		identity.ClusterSystemIdentifier,
	).Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if !visible {
		var (
			backendStart sql.NullTime
			application  sql.NullString
			user         sql.NullString
			databaseOID  sql.NullInt64
			databaseName sql.NullString
		)
		detailErr := queryer.QueryRowContext(ctx, `
SELECT backend_start, application_name, usename, datid::bigint, datname
FROM pg_catalog.pg_stat_activity
WHERE pid = $1`, identity.PID).Scan(
			&backendStart,
			&application,
			&user,
			&databaseOID,
			&databaseName,
		)
		t.Fatalf(
			"control session is not visible: want=%+v observed=(%+v,%+v,%+v,%+v,%+v) detail_error=%v",
			identity,
			backendStart,
			application,
			user,
			databaseOID,
			databaseName,
			detailErr,
		)
	}
}

func assertSchema56PostgresBackendGone(
	t *testing.T,
	ctx context.Context,
	queryer schema56ControlPlaneSQLQueryRower,
	pid int32,
) {
	t.Helper()
	for {
		var exists bool
		if err := queryer.QueryRowContext(
			ctx,
			`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = $1)`,
			pid,
		).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("owned PostgreSQL backend %d remained after close: %v", pid, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func readSchemaMigrationMarkerFromQueryer(
	ctx context.Context,
	queryer schema56ControlPlaneSQLQueryRower,
) (schemaMigrationMarker, error) {
	var marker schemaMigrationMarker
	if err := queryer.QueryRowContext(
		ctx,
		`SELECT version, dirty FROM public.schema_migrations`,
	).Scan(&marker.Version, &marker.Dirty); err != nil {
		return schemaMigrationMarker{}, err
	}
	return marker, nil
}
