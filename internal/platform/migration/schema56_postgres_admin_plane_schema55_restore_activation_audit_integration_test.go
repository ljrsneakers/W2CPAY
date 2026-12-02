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

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationPostgresIntegration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_RESTORE_ACTIVATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 restore/activation PostgreSQL integration is not enabled")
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback()

	var clusterSystemID string
	var databaseOID uint32
	var databaseName string
	var generation uint64
	if err := transaction.QueryRowContext(ctx, `
SELECT control.system_identifier::text,database.oid,database.datname,disposition.generation
FROM pg_catalog.pg_control_system() AS control
JOIN pg_catalog.pg_database AS database ON database.datname=pg_catalog.current_database()
JOIN infra.runtime_disposition_v1 AS disposition ON disposition.singleton`).Scan(
		&clusterSystemID,
		&databaseOID,
		&databaseName,
		&generation,
	); err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneSelector{
		deploymentRootSHA256:  sha256.Sum256([]byte("pg16-integration-external-deployment-root")),
		clusterSystemID:       clusterSystemID,
		targetDatabaseOID:     databaseOID,
		targetDatabaseName:    databaseName,
		generation:            generation,
		controllerSHA256:      sha256.Sum256([]byte("pg16-integration-controller")),
		issuerSHA256:          sha256.Sum256([]byte("pg16-integration-issuer")),
		credentialSetSHA256:   sha256.Sum256([]byte("pg16-integration-credential-set")),
		aclWriterSetSHA256:    sha256.Sum256([]byte("pg16-integration-acl-writer-set")),
		exactRosterSHA256:     sha256.Sum256([]byte("pg16-integration-exact-roster")),
		hbaPolicySHA256:       sha256.Sum256([]byte("pg16-integration-hba-policy")),
		hbaPolicyVersion:      1,
		hbaReloadSHA256:       sha256.Sum256([]byte("pg16-integration-hba-reload")),
		controlSessionsSHA256: sha256.Sum256([]byte("pg16-integration-control-sessions")),
	}
	lease, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("pg16-integration-exclusive-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	lease.lifetime = schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	defer lease.lifetime.close()
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{
			transitionSHA256: sha256.Sum256([]byte("pg16-integration-schema55-restore-activation")),
		},
	}
	adapter, err := newSchema56PostgresAdminPlaneSchema55SQLAdapter(
		&schema56PostgresAdminPlaneAuthoritySQLTransaction{transaction: transaction},
		capability,
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		ctx,
		capability,
		selector,
		lease,
		adapter,
	)
	if err != nil || schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(evidence) != nil {
		t.Fatalf("Schema55 restore/activation audit = %#v/%v", evidence, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SCHEMA56_RESTORE_ACTIVATION_PG16_OK|%x\n", evidence.factsSHA256)
}
