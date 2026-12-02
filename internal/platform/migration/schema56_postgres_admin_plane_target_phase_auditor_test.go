package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

type schema56PostgresAdminPlaneTargetContinuityFake struct {
	observation schema56PostgresAdminPlaneTargetContinuityObservation
	err         error
}

func (fake *schema56PostgresAdminPlaneTargetContinuityFake) auditTargetContinuity(
	context.Context,
	*sql.Tx,
	schema56PostgresAdminPlaneCrashKey,
	schema56PostgresAdminPlaneDurablePhase,
) (schema56PostgresAdminPlaneTargetContinuityObservation, error) {
	return fake.observation, fake.err
}

func TestSchema56PostgresAdminPlaneTargetPhaseAuditorConstructorAndBoundary(t *testing.T) {
	manifest, err := schema56PostgresAdminPlaneApprovedCrashManifest()
	if err != nil {
		t.Fatal(err)
	}
	continuity := &schema56PostgresAdminPlaneTargetContinuityFake{}
	auditor := &schema56PostgresAdminPlaneTargetPhaseAuditor{
		manifest: manifest, continuity: continuity,
	}
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       sha256.Sum256([]byte("target-phase-selector")),
		stoppedReceiptSHA256: sha256.Sum256([]byte("target-phase-stopped")),
		manifestSHA256:       manifest.factsSHA256,
	}
	observation, err := auditor.auditCrashPhase(
		context.Background(), nil, key, schema56PostgresAdminPlaneDurableDirty56,
	)
	if !errors.Is(err, errSchema56PostgresAdminPlaneTargetPhaseAuditor) ||
		observation != (schema56PostgresAdminPlaneCrashPhaseObservation{}) {
		t.Fatalf("nil transaction = %#v/%v", observation, err)
	}
	if invalid, err := newSchema56PostgresAdminPlaneTargetPhaseAuditor(
		schema56PostgresAdminPlaneCrashManifest{}, nil,
	); !errors.Is(err, errSchema56PostgresAdminPlaneTargetPhaseAuditor) || invalid != nil {
		t.Fatalf("invalid manifest = %#v/%v", invalid, err)
	}
	if invalid, err := newSchema56PostgresAdminPlaneTargetPhaseAuditor(manifest, nil); !errors.Is(
		err, errSchema56PostgresAdminPlaneTargetPhaseAuditor,
	) || invalid != nil {
		t.Fatalf("nil provider = %#v/%v", invalid, err)
	}
}

func TestSchema56PostgresAdminPlaneTargetContinuityDatabaseRosterRequiresExactStoppedCluster(t *testing.T) {
	auditor := &schema56PostgresAdminPlaneTargetContinuityPostgresAuditor{
		selector: schema56PostgresExternalAdminPlaneSelector{
			targetDatabaseOID: 42, targetDatabaseName: "w2cpay",
		},
		plane: &schema56PostgresControlPlane{controlDatabase: "postgres"},
	}
	valid := []schema56PostgresAdminPlaneTargetContinuityDatabaseRow{
		{databaseOID: 40, databaseName: "postgres", databaseOwner: schema56PostgresExpectedMigrationRole},
		{databaseOID: 41, databaseName: "template0", databaseOwner: schema56PostgresExpectedMigrationRole, isTemplate: true},
		{databaseOID: 43, databaseName: "template1", databaseOwner: schema56PostgresExpectedMigrationRole, isTemplate: true},
		{databaseOID: 42, databaseName: "w2cpay", databaseOwner: schema56PostgresExpectedMigrationRole},
	}
	if err := auditor.validateStoppedDatabaseRoster(valid); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]schema56PostgresAdminPlaneTargetContinuityDatabaseRow){
		"admission open": func(rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow) { rows[3].allowConnections = true },
		"target oid":     func(rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow) { rows[3].databaseOID++ },
		"missing db":     func(rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow) { rows[0].databaseName = "other" },
		"owner":          func(rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow) { rows[0].databaseOwner = "other" },
		"template":       func(rows []schema56PostgresAdminPlaneTargetContinuityDatabaseRow) { rows[1].isTemplate = false },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := append([]schema56PostgresAdminPlaneTargetContinuityDatabaseRow(nil), valid...)
			mutate(candidate)
			if !errors.Is(
				auditor.validateStoppedDatabaseRoster(candidate),
				errSchema56PostgresAdminPlaneTargetPhaseAuditor,
			) {
				t.Fatal("drift accepted")
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneTargetContinuitySQLIsReadOnlyAndExact(t *testing.T) {
	for _, required := range []string{
		"transaction_isolation", "transaction_read_only", "synchronous_commit",
		"max_prepared_transactions", "max_worker_processes", "max_wal_senders",
		"pg_prepared_xacts", "pg_replication_slots", "pg_subscription",
		"pg_stat_activity", "schema_migrations",
	} {
		if !strings.Contains(schema56PostgresAdminPlaneTargetContinuityStateSQL, required) {
			t.Fatalf("state SQL missing %q", required)
		}
	}
	for _, statement := range []string{
		schema56PostgresAdminPlaneTargetContinuityStateSQL,
		schema56PostgresAdminPlaneTargetContinuityDatabaseSQL,
		schema56PostgresAdminPlaneTargetContinuitySessionsSQL,
	} {
		upper := strings.ToUpper(statement)
		for _, forbidden := range []string{
			"ALTER ", "CREATE ", "DROP ", "TRUNCATE ", "DELETE ", "UPDATE ",
			"INSERT ", "ALLOW_CONNECTIONS TRUE", "PG_TERMINATE_BACKEND",
		} {
			if strings.Contains(upper, forbidden) {
				t.Fatalf("continuity SQL contains %q", forbidden)
			}
		}
	}
}
