package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type schemaMigrationMarker struct {
	Version int64
	Dirty   bool
}

// This opt-in smoke proves the identity ABI against PostgreSQL 16 rather than
// only mocked Scan destinations. The fixture must already own the normal
// schema_migrations table; the test creates no candidate schema or 000056
// object and does not advance its version.
func TestPostgresControlSessionIdentityPG16Smoke(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_POSTGRES16_TEST_DATABASE_URL")
	if databaseURL == "" {
		// Retain the established variable as a compatibility fallback for the
		// clean-v55 fixture used by the future Schema56 integration suite.
		databaseURL = os.Getenv("W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL")
	}
	if databaseURL == "" {
		t.Skip("W2CPAY_POSTGRES16_TEST_DATABASE_URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	outerPool, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := outerPool.Close(); closeErr != nil {
			t.Errorf("close outer identity pool: %v", closeErr)
		}
	}()
	var serverVersionNumber int
	if err := outerPool.QueryRowContext(
		ctx,
		`SELECT current_setting('server_version_num')::integer`,
	).Scan(&serverVersionNumber); err != nil {
		t.Fatal(err)
	}
	if serverVersionNumber/10_000 != 16 {
		t.Fatalf("PostgreSQL server major version = %d, want 16", serverVersionNumber/10_000)
	}
	baselineMarker, err := readSchemaMigrationMarker(ctx, outerPool)
	if err != nil {
		t.Fatalf("fixture precondition: %v", err)
	}
	// Registered after the pool close defer and before all connection/driver
	// cleanup defers, so this runs after Unlock/Close on a fresh statement but
	// before outerPool is closed. It also runs on every failure path.
	defer func() {
		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer verifyCancel()
		finalMarker, markerErr := readSchemaMigrationMarker(verifyCtx, outerPool)
		if markerErr != nil {
			t.Errorf("fixture postcondition: %v", markerErr)
			return
		}
		if finalMarker != baselineMarker {
			t.Errorf("schema_migrations marker changed: before=%+v after=%+v", baselineMarker, finalMarker)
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
		if rollbackErr := outerTransaction.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback outer identity transaction: %v", rollbackErr)
		}
		if closeErr := outerConnection.Close(); closeErr != nil {
			t.Errorf("close outer identity connection: %v", closeErr)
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
		return outerTransaction.QueryRowContext(
			queryCtx,
			statement,
			arguments...,
		)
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
	driver.wait = 2 * time.Second
	driver.poll = 10 * time.Millisecond
	defer func() {
		if closeErr := driver.Close(); closeErr != nil {
			t.Errorf("close bounded identity driver: %v", closeErr)
		}
	}()
	if _, err := driver.migrationDriverControlSessionIdentity(ctx); !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("pre-lock provider error = %v", err)
	}
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	// Bind directly after Lock. The protected configure step must establish the
	// dedicated application_name itself; a generic identity read must not be a
	// hidden production precondition.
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
	sessions, err := requireProtectedMigrationControlSessions(protectedCtx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions.all()) != 2 {
		t.Fatalf("protected control sessions = %d, want 2", len(sessions.all()))
	}
	capabilities, err :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(
			protectedCtx,
		)
	if err != nil {
		t.Fatal(err)
	}
	migrationCapability, exists := capabilities.capability(
		postgresControlSessionMigrationDriver,
	)
	if !exists {
		t.Fatal("protected context is missing migration-driver capability")
	}
	for _, capability := range []*schema56ProtectedPostgresControlSessionCapability{
		outerCapability,
		migrationCapability,
	} {
		if _, err := capability.freshAttestation(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertPostgresControlSessionVisible(t, ctx, outerPool, outerIdentity)
	assertPostgresControlSessionVisible(t, ctx, outerPool, migrationIdentity)
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
	if _, err := driver.migrationDriverControlSessionIdentity(ctx); !errors.Is(err, ErrPostgresControlSessionIdentity) {
		t.Fatalf("post-unlock provider error = %v", err)
	}
	if _, err := migrationCapability.freshAttestation(ctx); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-unlock migration capability error = %v", err)
	}
	outerCapability.revoke()
	if _, err := outerCapability.freshAttestation(ctx); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("post-revoke outer capability error = %v", err)
	}
}

func TestSchema56ProtectedMigrationDriverCanonicalPublicSchemaPG16(t *testing.T) {
	databaseURL := schema56ProtectedPostgres16TestDatabaseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	baseline, err := readSchemaMigrationMarker(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	schemaName := fmt.Sprintf("schema56_evil_%d", time.Now().UnixNano())
	identifier := pgx.Identifier{schemaName}.Sanitize()
	if _, err := database.ExecContext(ctx, `CREATE SCHEMA `+identifier); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		if _, cleanupErr := database.ExecContext(
			cleanupCtx,
			`DROP SCHEMA `+identifier+` CASCADE`,
		); cleanupErr != nil {
			t.Errorf("drop test schema: %v", cleanupErr)
		}
	}()
	if _, err := database.ExecContext(
		ctx,
		`CREATE TABLE `+identifier+`.schema_migrations (`+
			`version bigint NOT NULL, dirty boolean NOT NULL)`,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(
		ctx,
		`INSERT INTO `+identifier+`.schema_migrations(version, dirty) VALUES (999, true)`,
	); err != nil {
		t.Fatal(err)
	}

	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schemaName
	rawDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		config.ConnString(),
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	driver := rawDriver.(*boundedPostgresLockDriver)
	version, dirty, err := driver.Version()
	if err != nil {
		_ = driver.Close()
		t.Fatal(err)
	}
	if closeErr := driver.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if int64(version) != baseline.Version || dirty != baseline.Dirty || version == 999 {
		t.Fatalf(
			"canonical marker = (%d,%t), want public (%d,%t)",
			version,
			dirty,
			baseline.Version,
			baseline.Dirty,
		)
	}
}

func TestSchema56ProtectedMigrationDriverDisablesIdleSessionTimeoutPG16(t *testing.T) {
	databaseURL := schema56ProtectedPostgres16TestDatabaseURL(t)
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["idle_session_timeout"] = "1000"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rawDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		config.ConnString(),
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	driver := rawDriver.(*boundedPostgresLockDriver)
	driver.wait = 3 * time.Second
	driver.poll = 10 * time.Millisecond
	defer driver.Close()
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capability, err := driver.schema56ProtectedMigrationDriverCapability(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	attestation, err := capability.freshAttestation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if attestation.IdleSessionTimeout != "0" ||
		attestation.IdleInTransactionTimeout != "0" {
		t.Fatalf("protected idle timeouts = %+v", attestation)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56ProtectedMigrationDriverDetectsAdvisoryLockLossPG16(t *testing.T) {
	databaseURL := schema56ProtectedPostgres16TestDatabaseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rawDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	driver := rawDriver.(*boundedPostgresLockDriver)
	driver.wait = 3 * time.Second
	driver.poll = 10 * time.Millisecond
	defer driver.Close()
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	capability, err := driver.schema56ProtectedMigrationDriverCapability(ctx)
	if err != nil {
		t.Fatal(err)
	}
	released, err := driver.unlock(ctx)
	if err != nil || !released {
		t.Fatalf("out-of-band advisory unlock = (%t, %v)", released, err)
	}
	if _, err := capability.freshAttestation(ctx); !errors.Is(
		err,
		ErrSchema56ProtectedPostgresControlSession,
	) {
		t.Fatalf("lost-lock attestation error = %v", err)
	}

	competitorRaw, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	competitor := competitorRaw.(*boundedPostgresLockDriver)
	competitor.wait = 3 * time.Second
	competitor.poll = 10 * time.Millisecond
	defer competitor.Close()
	if err := competitor.Lock(); err != nil {
		t.Fatalf("competitor did not acquire released lock: %v", err)
	}
	if err := driver.Unlock(); !errors.Is(err, ErrMigrationDriverLockLost) {
		t.Fatalf("bounded driver lost-lock error = %v", err)
	}
	if err := competitor.Unlock(); err != nil {
		t.Fatal(err)
	}
}

func schema56ProtectedPostgres16TestDatabaseURL(t *testing.T) string {
	t.Helper()
	databaseURL := os.Getenv("W2CPAY_POSTGRES16_TEST_DATABASE_URL")
	if databaseURL == "" {
		databaseURL = os.Getenv("W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL")
	}
	if databaseURL == "" {
		t.Skip("W2CPAY_POSTGRES16_TEST_DATABASE_URL is not configured")
	}
	return databaseURL
}

func readSchemaMigrationMarker(
	ctx context.Context,
	database *sql.DB,
) (schemaMigrationMarker, error) {
	var tableExists bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL`,
	).Scan(&tableExists); err != nil {
		return schemaMigrationMarker{}, fmt.Errorf("check public.schema_migrations: %w", err)
	}
	if !tableExists {
		return schemaMigrationMarker{}, errors.New("public.schema_migrations must already exist")
	}
	rows, err := database.QueryContext(ctx, `SELECT version, dirty FROM public.schema_migrations LIMIT 2`)
	if err != nil {
		return schemaMigrationMarker{}, fmt.Errorf("read public.schema_migrations: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rowsErr := rows.Err(); rowsErr != nil {
			return schemaMigrationMarker{}, fmt.Errorf("read public.schema_migrations row: %w", rowsErr)
		}
		return schemaMigrationMarker{}, errors.New("public.schema_migrations must contain exactly one row; found zero")
	}
	var marker schemaMigrationMarker
	if err := rows.Scan(&marker.Version, &marker.Dirty); err != nil {
		return schemaMigrationMarker{}, fmt.Errorf("scan public.schema_migrations marker: %w", err)
	}
	if rows.Next() {
		return schemaMigrationMarker{}, errors.New("public.schema_migrations must contain exactly one row; found multiple")
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return schemaMigrationMarker{}, fmt.Errorf("finish reading public.schema_migrations: %w", rowsErr)
	}
	return marker, nil
}

func assertPostgresControlSessionVisible(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	identity postgresControlSessionIdentity,
) {
	t.Helper()
	var visible bool
	err := database.QueryRowContext(ctx, `
WITH control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
)
SELECT EXISTS (
	SELECT 1
	FROM pg_catalog.pg_stat_activity AS activity
	JOIN pg_catalog.pg_database AS database ON database.oid = activity.datid
	CROSS JOIN control
	WHERE activity.pid = $1
	  AND activity.backend_start = $2
	  AND activity.application_name = $3
	  AND database.oid::bigint = $4
	  AND database.datname = $5
	  AND control.system_identifier = $6
)`,
		identity.PID,
		identity.BackendStart,
		identity.ApplicationName,
		int64(identity.DatabaseOID),
		identity.DatabaseName,
		identity.ClusterSystemIdentifier,
	).Scan(&visible)
	if err != nil {
		t.Fatal(err)
	}
	if !visible {
		t.Fatalf("control session identity is not visible: %#v", identity)
	}
}
