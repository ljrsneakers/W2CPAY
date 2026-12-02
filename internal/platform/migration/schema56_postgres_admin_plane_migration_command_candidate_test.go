package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneMigrationCommandEnvironmentIsFixedCandidate(
	t *testing.T,
) {
	valid := []string{
		schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate + "=" +
			schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate,
		schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate + "=" +
			schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate,
		"PATH=/usr/bin",
	}
	files, err := schema56PostgresAdminPlaneMigrationCommandFilesFromEnvironmentCandidate(valid)
	if err != nil ||
		files.databaseURL != schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate ||
		files.approval != schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate {
		t.Fatalf("fixed command files = %#v/%v", files, err)
	}
	for _, environment := range [][]string{
		valid[:1],
		append(append([]string{}, valid...), "PGPASSWORD=secret"),
		append(append([]string{}, valid...), "W2CPAY_SCHEMA56_MIGRATION_COMMAND_TARGET=56"),
		append(append([]string{}, valid...), valid[0]),
		{
			schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate + "=/tmp/database",
			schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate + "=" +
				schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate,
		},
	} {
		if _, err := schema56PostgresAdminPlaneMigrationCommandFilesFromEnvironmentCandidate(
			environment,
		); !errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
			t.Fatalf("unsafe command environment error = %v", err)
		}
	}
}

func TestSchema56PostgresAdminPlaneMigrationCommandApprovalBindsDSNAndSourceCandidate(
	t *testing.T,
) {
	dsn := "postgres://w2cpay_owner:01234567890123456789012345678901@database.example:5432/w2cpay"
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(dsn))
	approval := schema56PostgresAdminPlaneMigrationCommandApprovalCandidate{
		Schema:                schema56PostgresAdminPlaneMigrationCommandApprovalSchemaCandidate,
		Target:                56,
		ReleaseSchemaMax:      54,
		DatabaseURLSHA256:     hex.EncodeToString(digest[:]),
		MigrationUpSHA256:     descriptor.UpSHA256,
		ExplicitAuthorization: schema56PostgresAdminPlaneMigrationCommandApprovalAuthorizationCandidate,
	}
	raw, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresAdminPlaneParseMigrationCommandApprovalCandidate(
		raw,
		dsn,
	); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*schema56PostgresAdminPlaneMigrationCommandApprovalCandidate){
		func(value *schema56PostgresAdminPlaneMigrationCommandApprovalCandidate) { value.Target = 57 },
		func(value *schema56PostgresAdminPlaneMigrationCommandApprovalCandidate) { value.ReleaseSchemaMax = 55 },
		func(value *schema56PostgresAdminPlaneMigrationCommandApprovalCandidate) {
			value.DatabaseURLSHA256 = hex.EncodeToString(make([]byte, 32))
		},
		func(value *schema56PostgresAdminPlaneMigrationCommandApprovalCandidate) {
			value.MigrationUpSHA256 = hex.EncodeToString(make([]byte, 32))
		},
		func(value *schema56PostgresAdminPlaneMigrationCommandApprovalCandidate) {
			value.ExplicitAuthorization = "approved"
		},
	} {
		drifted := approval
		mutate(&drifted)
		driftedRaw, marshalErr := json.Marshal(drifted)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, err := schema56PostgresAdminPlaneParseMigrationCommandApprovalCandidate(
			driftedRaw,
			dsn,
		); !errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
			t.Fatalf("drifted approval error = %v", err)
		}
	}
	if _, err := schema56PostgresAdminPlaneParseMigrationCommandApprovalCandidate(
		append(append([]byte{}, raw...), '\n'),
		dsn,
	); !errors.Is(err, errSchema56PostgresAdminPlaneRunnerCandidate) {
		t.Fatalf("noncanonical approval error = %v", err)
	}
}
