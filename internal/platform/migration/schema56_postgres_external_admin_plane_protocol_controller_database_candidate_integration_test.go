//go:build linux

package migration

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseAttestationPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL is not set")
	}
	databaseCAFile := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE")
	if databaseCAFile == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE is not set")
	}
	adminURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if adminURL == "" {
		t.Skip("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		databaseURL, databaseCAFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	database, err := openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if database.Stats().MaxOpenConnections != 1 {
		t.Fatalf("controller database maximum connections=%d", database.Stats().MaxOpenConnections)
	}
	if err := database.QueryRowContext(ctx, `
SELECT count(*) FROM w2cpay_schema56_controller.operation_journal_v1`).Scan(new(int64)); err == nil {
		t.Fatal("attested runtime login unexpectedly read the journal directly")
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	admin, err := sql.Open("pgx", adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(ctx, `ALTER ROLE w2cpay_schema56_controller_runtime_login CREATEDB`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.ExecContext(context.Background(), `ALTER ROLE w2cpay_schema56_controller_runtime_login NOCREATEDB`); err != nil {
			t.Errorf("restore controller LOGIN attributes: %v", err)
		}
	}()
	if database, err := openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(ctx, config); err == nil {
		_ = database.Close()
		t.Fatal("controller database attestation accepted CREATEDB drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseRejectsNonTLSConfig(t *testing.T) {
	fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
	config, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		"postgres://w2cpay_schema56_controller_runtime_login:controller-runtime-password-0123456789abcdef@127.0.0.1:5432/controller?sslmode=verify-full&sslrootcert="+
			fixture.files.databaseCAFile+"&connect_timeout=5&target_session_attrs=read-write",
		fixture.files.databaseCAFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	config.TLSConfig = nil
	if schema56PostgresExternalAdminPlaneProtocolControllerDatabaseConfigValidCandidate(config) {
		t.Fatal("controller database accepted a non-TLS config")
	}
}
