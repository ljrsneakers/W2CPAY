package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func schema56PostgresAdminPlaneBusinessFingerprintPG16(
	t *testing.T,
	databaseURL string,
) [sha256.Size]byte {
	t.Helper()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: sha256.Sum256([]byte("schema56-target-business-pg16")),
		},
	}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		&schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		capability,
	)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(
		ctx, capability, adapter,
	)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func TestSchema56PostgresAdminPlaneTargetBusinessAuditPG16(t *testing.T) {
	stoppedURL := os.Getenv("W2CPAY_SCHEMA56_STOPPED55_BUSINESS_DATABASE_URL")
	targetURL := os.Getenv("W2CPAY_SCHEMA56_TARGET56_BUSINESS_DATABASE_URL")
	if stoppedURL == "" || targetURL == "" {
		t.Skip("set stopped55 and target56 business PG16 database URLs")
	}
	stopped := schema56PostgresAdminPlaneBusinessFingerprintPG16(t, stoppedURL)
	database, err := sql.Open("pgx", targetURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	transaction, err := connection.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       sha256.Sum256([]byte("target-business-selector")),
		stoppedReceiptSHA256: sha256.Sum256([]byte("target-business-stopped")),
		manifestSHA256:       manifest.factsSHA256,
	}
	target, err := schema56PostgresAdminPlaneAuditTargetBusinessPostgres(
		ctx, transaction, key, stopped,
	)
	if err != nil || target != stopped {
		t.Fatalf("target business = %x/%v, stopped %x", target, err, stopped)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_BUSINESS_AUDIT_PG16_OK|1")
}

func TestSchema56PostgresAdminPlaneProcessDeathTargetSQLClassificationPG16(t *testing.T) {
	stoppedURL := os.Getenv("W2CPAY_SCHEMA56_STOPPED55_BUSINESS_DATABASE_URL")
	targetURL := os.Getenv("W2CPAY_SCHEMA56_TARGET56_BUSINESS_DATABASE_URL")
	if stoppedURL == "" || targetURL == "" {
		t.Skip("set stopped55 and target56 business PG16 database URLs")
	}
	stopped := schema56PostgresAdminPlaneBusinessFingerprintPG16(t, stoppedURL)
	if state, _, _, _ := schema56PostgresAdminPlaneClassifyProcessDeathTargetSQLPG16(
		t, stoppedURL, stopped, false,
	); state != schema56PostgresAdminPlaneProcessDeathTargetSQLAbsent {
		t.Fatalf("stopped55 target SQL state = %d", state)
	}
	state, catalog, authorization, business :=
		schema56PostgresAdminPlaneClassifyProcessDeathTargetSQLPG16(
			t, targetURL, stopped, false,
		)
	if state != schema56PostgresAdminPlaneProcessDeathTargetSQLExact ||
		catalog == ([sha256.Size]byte{}) || authorization == ([sha256.Size]byte{}) ||
		business != stopped {
		t.Fatalf("target56 SQL state = %d/%x/%x/%x", state, catalog, authorization, business)
	}
	if state, _, _, _ := schema56PostgresAdminPlaneClassifyProcessDeathTargetSQLPG16(
		t, targetURL, stopped, true,
	); state != schema56PostgresAdminPlaneProcessDeathTargetSQLInconsistent {
		t.Fatalf("drifted target56 SQL state = %d", state)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROCESS_DEATH_TARGET_SQL_CLASSIFICATION_PG16_OK|1")
}

func schema56PostgresAdminPlaneClassifyProcessDeathTargetSQLPG16(
	t *testing.T,
	databaseURL string,
	stoppedBusinessSHA256 [sha256.Size]byte,
	drift bool,
) (
	schema56PostgresAdminPlaneProcessDeathTargetSQLState,
	[sha256.Size]byte,
	[sha256.Size]byte,
	[sha256.Size]byte,
) {
	t.Helper()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	if drift {
		if _, err := transaction.ExecContext(
			ctx,
			`CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.__process_death_recovery_drift (id bigint)`,
		); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       sha256.Sum256([]byte("process-death-target-sql-selector")),
		stoppedReceiptSHA256: sha256.Sum256([]byte("process-death-target-sql-stopped")),
		manifestSHA256:       manifest.factsSHA256,
	}
	rows, rowsErr := schema56PostgresAdminPlaneReadTargetCatalogRows(ctx, transaction)
	observedCatalog, observedCatalogErr := schema56PostgresAdminPlaneTargetCatalogRowsSHA256(rows)
	observedAuthorization, observedAuthorizationErr := schema56PostgresAdminPlaneTargetAuthorizationRowsSHA256(rows)
	_, catalogErr := schema56PostgresAdminPlaneAuditTargetCatalogRows(rows)
	_, authorizationErr := schema56PostgresAdminPlaneAuditTargetAuthorizationRows(rows)
	_, businessErr := schema56PostgresAdminPlaneAuditTargetBusinessPostgres(
		ctx, transaction, key, stoppedBusinessSHA256,
	)
	t.Logf(
		"process-death target SQL diagnostic: rows=%d rowsErr=%v catalog=%x catalogDigestErr=%v catalogErr=%v authorization=%x authorizationDigestErr=%v authorizationErr=%v businessErr=%v drift=%t",
		len(rows), rowsErr, observedCatalog, observedCatalogErr, catalogErr,
		observedAuthorization, observedAuthorizationErr, authorizationErr, businessErr, drift,
	)
	return schema56PostgresAdminPlaneClassifyProcessDeathTargetSQL(
		ctx, transaction, key, stoppedBusinessSHA256,
	)
}
