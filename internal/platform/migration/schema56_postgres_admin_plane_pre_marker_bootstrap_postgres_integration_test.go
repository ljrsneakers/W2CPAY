package migration

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

func TestSchema56PostgresAdminPlanePreMarkerBootstrapProductionRelationPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	cleanup := func(cleanupCtx context.Context) {
		_, _ = database.ExecContext(cleanupCtx, `DROP SCHEMA IF EXISTS w2cpay_migration_admin CASCADE`)
		_, _ = database.ExecContext(cleanupCtx, `UPDATE public.schema_migrations SET version = 54, dirty = false`)
	}
	cleanup(ctx)
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		cleanup(cleanupCtx)
	}()
	if _, err := database.ExecContext(ctx, `UPDATE public.schema_migrations SET version = 55, dirty = false`); err != nil {
		t.Fatal(err)
	}

	selector, stopped, manifest, owner, truth := schema56PostgresAdminPlaneCrashValidFixture(t)
	transition := schema56PostgresAdminPlaneCrashTransition{
		key: schema56PostgresAdminPlaneCrashKey{
			selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
			stoppedReceiptSHA256: stopped.factsSHA256,
			manifestSHA256:       manifest.factsSHA256,
		},
		phase: schema56PostgresAdminPlaneDurableStopped55,
		owner: owner, manifest: manifest,
	}
	record, err := schema56PostgresAdminPlaneNewCrashRecord(transition, truth)
	if err != nil {
		t.Fatal(err)
	}

	transaction, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	if _, err := transaction.ExecContext(ctx, `SET LOCAL ROLE w2cpay_owner`); err != nil {
		t.Fatal(err)
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	defer lifetime.close()
	capabilityState := &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
		transitionSHA256: transition.key.manifestSHA256,
	}
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{state: capabilityState}
	adapter := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: transaction,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		lease:       schema56PostgresExternalAdminPlaneLeaseEvidence{lifetime: lifetime},
		manifest:    manifest,
		transition:  transition,
		capability:  capabilityState,
	}
	if err := adapter.stageExactBootstrapAndStopped55(ctx, capability, record); err != nil {
		t.Fatalf("stage production bootstrap relation: %v", err)
	}
	if err := adapter.verifyExactBootstrapAndStopped55(ctx, capability, record); err != nil {
		t.Fatalf("verify staged production bootstrap relation: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `RESET ROLE`); err != nil {
		t.Fatal(err)
	}
	var version int
	var dirty bool
	if err := transaction.QueryRowContext(ctx, `SELECT version, dirty FROM public.schema_migrations`).Scan(
		&version,
		&dirty,
	); err != nil || version != 55 || dirty {
		t.Fatalf("marker version/dirty/error = %d/%v/%v", version, dirty, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}

	resolution, err := database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resolution.Rollback()
	if _, err := resolution.ExecContext(ctx, `SET LOCAL ROLE w2cpay_owner`); err != nil {
		t.Fatal(err)
	}
	resolver := &schema56PostgresAdminPlanePreMarkerBootstrapPostgresTransaction{
		transaction: resolution,
		read:        &schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: resolution},
		lease:       schema56PostgresExternalAdminPlaneLeaseEvidence{lifetime: lifetime},
		manifest:    manifest,
		transition:  transition,
		capability:  capabilityState,
	}
	records, persistence, err := resolver.loadBootstrapRecords(ctx, transition.key)
	if err != nil || persistence != schema56PostgresAdminPlanePreMarkerBootstrapExact ||
		len(records) != 1 || records[0] != record {
		t.Fatalf("fresh records/persistence/error = %#v/%d/%v", records, persistence, err)
	}
	if err := resolution.Commit(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PRE_MARKER_BOOTSTRAP_PRODUCTION_RELATION_PG16_OK|1")
}
