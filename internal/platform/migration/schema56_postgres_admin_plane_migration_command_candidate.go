package migration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
)

const (
	schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate = "W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE"
	schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate    = "W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE"
	schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate      = "/run/secrets/schema56_target_database_url"
	schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate         = "/run/secrets/schema56_migration_approval"
	schema56PostgresAdminPlaneMigrationCommandMigrationsDirectoryCandidate        = "/app/migrations"
	schema56PostgresAdminPlaneMigrationCommandApprovalSchemaCandidate             = "w2cpay.schema56-migration-approval.v1"
	schema56PostgresAdminPlaneMigrationCommandApprovalAuthorizationCandidate      = "I_UNDERSTAND_SCHEMA56_IS_UNREGISTERED_AND_FAIL_STOPPED"
)

type schema56PostgresAdminPlaneMigrationCommandFilesCandidate struct {
	databaseURL string
	approval    string
}

type schema56PostgresAdminPlaneMigrationCommandApprovalCandidate struct {
	Schema                string `json:"schema"`
	Target                uint   `json:"target"`
	ReleaseSchemaMax      uint   `json:"release_schema_max"`
	DatabaseURLSHA256     string `json:"database_url_sha256"`
	MigrationUpSHA256     string `json:"migration_up_sha256"`
	ExplicitAuthorization string `json:"explicit_authorization"`
}

func schema56PostgresAdminPlaneMigrationCommandFilesFromEnvironmentCandidate(
	environment []string,
) (schema56PostgresAdminPlaneMigrationCommandFilesCandidate, error) {
	var files schema56PostgresAdminPlaneMigrationCommandFilesCandidate
	for _, assignment := range environment {
		name, value, ok := strings.Cut(assignment, "=")
		if !ok || name == "" || strings.HasPrefix(name, "PG") {
			return files, errSchema56PostgresAdminPlaneRunnerCandidate
		}
		switch name {
		case schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate:
			if files.databaseURL != "" ||
				value != schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate {
				return files, errSchema56PostgresAdminPlaneRunnerCandidate
			}
			files.databaseURL = value
		case schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate:
			if files.approval != "" ||
				value != schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate {
				return files, errSchema56PostgresAdminPlaneRunnerCandidate
			}
			files.approval = value
		default:
			if strings.HasPrefix(name, "W2CPAY_SCHEMA56_MIGRATION_COMMAND_") {
				return files, errSchema56PostgresAdminPlaneRunnerCandidate
			}
		}
	}
	if files.databaseURL != schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate ||
		files.approval != schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate {
		return files, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return files, nil
}

func schema56PostgresAdminPlaneParseMigrationCommandApprovalCandidate(
	raw []byte,
	targetDatabaseDSN string,
) (schema56PostgresAdminPlaneMigrationCommandApprovalCandidate, error) {
	var approval schema56PostgresAdminPlaneMigrationCommandApprovalCandidate
	if len(raw) == 0 || targetDatabaseDSN == "" ||
		strings.TrimSpace(targetDatabaseDSN) != targetDatabaseDSN {
		return approval, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&approval) != nil {
		return approval, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return approval, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	canonical, err := json.Marshal(approval)
	descriptor, descriptorErr := schema56PostgresAdminPlaneUnregisteredDescriptor()
	databaseURLSHA256 := sha256.Sum256([]byte(targetDatabaseDSN))
	if err != nil || descriptorErr != nil || !bytes.Equal(raw, canonical) ||
		approval.Schema != schema56PostgresAdminPlaneMigrationCommandApprovalSchemaCandidate ||
		approval.Target != 56 || approval.ReleaseSchemaMax != 54 ||
		approval.DatabaseURLSHA256 != hex.EncodeToString(databaseURLSHA256[:]) ||
		approval.MigrationUpSHA256 != descriptor.UpSHA256 ||
		approval.ExplicitAuthorization !=
			schema56PostgresAdminPlaneMigrationCommandApprovalAuthorizationCandidate ||
		IsCompiledCandidateTarget(56) || ReleaseSchemaMax != 54 {
		return approval, errSchema56PostgresAdminPlaneRunnerCandidate
	}
	return approval, nil
}
