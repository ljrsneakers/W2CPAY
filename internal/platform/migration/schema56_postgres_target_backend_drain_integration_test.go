package migration

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"
)

// TestSchema56PostgresTargetBackendDrainSQLPG16PrepareOnly is opt-in. It asks
// PostgreSQL 16 to parse and describe the drain statement, which catches stale
// pg_catalog column names and parameter-type errors. PrepareContext does not
// execute the statement: this test never calls Exec, Query, or QueryRow on the
// prepared handle, so pg_stat_clear_snapshot and pg_terminate_backend cannot
// run. The handle is immediately closed and the clean-v55 marker is rechecked.
func TestSchema56PostgresTargetBackendDrainSQLPG16PrepareOnly(t *testing.T) {
	databaseURL := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL",
	))
	if databaseURL == "" {
		databaseURL = strings.TrimSpace(os.Getenv(
			"W2CPAY_MIGRATION_POSTGRES_URL",
		))
	}
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL for the PG16 prepare-only test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal("open PostgreSQL 16 prepare-only fixture")
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			t.Errorf("close PostgreSQL 16 prepare-only fixture: %v", closeErr)
		}
	}()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}

	var serverVersionNumber int
	if err := database.QueryRowContext(
		ctx,
		`SELECT pg_catalog.current_setting('server_version_num')::integer`,
	).Scan(&serverVersionNumber); err != nil {
		t.Fatal(err)
	}
	if serverVersionNumber/10_000 != 16 {
		t.Fatalf(
			"PostgreSQL server major version = %d, want 16",
			serverVersionNumber/10_000,
		)
	}

	baselineMarker, err := readSchemaMigrationMarker(ctx, database)
	if err != nil {
		t.Fatalf("prepare-only fixture marker precondition: %v", err)
	}
	if baselineMarker != (schemaMigrationMarker{Version: 55, Dirty: false}) {
		t.Fatalf("prepare-only fixture marker = %+v, want clean v55", baselineMarker)
	}
	defer func() {
		verifyCtx, verifyCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer verifyCancel()
		finalMarker, markerErr := readSchemaMigrationMarker(verifyCtx, database)
		if markerErr != nil {
			t.Errorf("prepare-only fixture marker postcondition: %v", markerErr)
			return
		}
		if finalMarker != baselineMarker {
			t.Errorf(
				"schema marker changed during prepare-only test: before=%+v after=%+v",
				baselineMarker,
				finalMarker,
			)
		}
	}()

	statement, err := database.PrepareContext(
		ctx,
		schema56PostgresTargetBackendDrainSQL,
	)
	if err != nil {
		t.Fatalf("PostgreSQL 16 parse/describe drain SQL: %v", err)
	}
	if err := statement.Close(); err != nil {
		t.Fatalf("close parsed drain statement: %v", err)
	}
}
