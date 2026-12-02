package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"
)

type schema56PostgresAdminPlaneExternalCurrentPrimaryBindingPostgresTransaction struct {
	transaction *sql.Tx
}

func (transaction *schema56PostgresAdminPlaneExternalCurrentPrimaryBindingPostgresTransaction) loadExternalCurrentPrimaryIdentityRows(
	ctx context.Context,
	_ schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	if transaction == nil || transaction.transaction == nil {
		return nil, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	rows, err := transaction.transaction.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil || len(columns) != schema56PostgresAdminPlaneExternalCurrentPrimaryBindingAuditRawWidth {
		return nil, errSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingAudit
	}
	result := make([][]string, 0, 1)
	for rows.Next() {
		row := make([]string, len(columns))
		destinations := make([]any, len(columns))
		for index := range row {
			destinations[index] = &row[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return nil, err
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func TestSchema56PostgresAdminPlaneExternalCurrentPrimaryBindingPostgresIntegration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_EXTERNAL_CURRENT_PRIMARY_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 external current-primary PostgreSQL integration is not enabled")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()
	var clusterSystemID, databaseName string
	var databaseOID uint32
	if err := transaction.QueryRowContext(ctx, `
SELECT control.system_identifier::text,database.oid,database.datname::text
FROM pg_catalog.pg_control_system() AS control
JOIN pg_catalog.pg_database AS database ON database.datname = pg_catalog.current_database()`).Scan(
		&clusterSystemID, &databaseOID, &databaseName,
	); err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneSelector{
		deploymentRootSHA256:  sha256.Sum256([]byte("pg16-deployment-root")),
		clusterSystemID:       clusterSystemID,
		targetDatabaseOID:     databaseOID,
		targetDatabaseName:    databaseName,
		generation:            7,
		controllerSHA256:      sha256.Sum256([]byte("pg16-controller")),
		issuerSHA256:          sha256.Sum256([]byte("pg16-issuer")),
		credentialSetSHA256:   sha256.Sum256([]byte("pg16-credential-set")),
		aclWriterSetSHA256:    sha256.Sum256([]byte("pg16-writer-set")),
		exactRosterSHA256:     sha256.Sum256([]byte("pg16-roster")),
		hbaPolicySHA256:       sha256.Sum256([]byte("pg16-hba-policy")),
		hbaPolicyVersion:      3,
		hbaReloadSHA256:       sha256.Sum256([]byte("pg16-hba-reload")),
		controlSessionsSHA256: sha256.Sum256([]byte("pg16-control-sessions")),
	}
	lease, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector, sha256.Sum256([]byte("pg16-exclusive-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	lease.lifetime = schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	defer lease.lifetime.close()
	transition := sha256.Sum256([]byte("schema56-external-current-primary-pg16"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: transition,
		},
	}
	digest, err := schema56PostgresAdminPlaneAuditExternalCurrentPrimaryBinding(
		ctx, capability, selector, lease,
		&schema56PostgresAdminPlaneExternalCurrentPrimaryBindingPostgresTransaction{
			transaction: transaction,
		},
	)
	if err != nil || digest == ([sha256.Size]byte{}) {
		t.Fatalf("external current-primary binding = %x/%v", digest, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SCHEMA56_EXTERNAL_CURRENT_PRIMARY_PG16_OK|%x\n", digest)
}
