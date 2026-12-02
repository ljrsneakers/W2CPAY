package migration

import (
	"context"
	"os"
	"strings"
)

const (
	schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment  = "W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE"
	schema56PostgresExternalAdminPlaneRuntimeConsumerSHAFileEnvironment  = "W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE"
	schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment = "W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE"

	schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath  = "/run/secrets/schema56_external_authorization_database_url"
	schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath  = "/run/secrets/schema56_external_authorization_consumer_principal_sha256"
	schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath = "/run/secrets/schema56_external_authority_sha256"
)

// schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate maps
// only fixed secret-file names. It never accepts secret material, a DSN, a
// target, a command, or a migration decision from the environment. Ambient
// libpq variables are refused so pgx cannot silently merge a service file,
// credential, TLS setting, target-session policy, or runtime parameter into
// the separately parsed authorization URL.
func schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(
	environment []string,
) (schema56PostgresExternalAdminPlaneRuntimeFilesCandidate, error) {
	values := make(map[string]string, 3)
	for _, assignment := range environment {
		name, value, ok := strings.Cut(assignment, "=")
		if !ok || name == "" {
			return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
		}
		if strings.HasPrefix(name, "PG") {
			return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{},
				errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
		}
		switch name {
		case schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment,
			schema56PostgresExternalAdminPlaneRuntimeConsumerSHAFileEnvironment,
			schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment:
			if _, duplicate := values[name]; duplicate {
				return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
			}
			values[name] = value
		default:
			if strings.HasPrefix(name, "W2CPAY_SCHEMA56_EXTERNAL_") {
				return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{},
					errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
			}
		}
	}
	if values[schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment] !=
		schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath ||
		values[schema56PostgresExternalAdminPlaneRuntimeConsumerSHAFileEnvironment] !=
			schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath ||
		values[schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment] !=
			schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath {
		return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{
		authorizationDatabaseURLFile: schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath,
		consumerPrincipalSHA256File:  schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath,
		externalAuthoritySHA256File:  schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath,
	}, nil
}

// This remains package-private and unregistered. It is the only process-
// environment entry to the candidate runtime root and delegates all file,
// endpoint, identity, TLS, database, ACL, and lifecycle validation to the
// lower constructor.
func newSchema56PostgresExternalAdminPlaneRuntimeRootFromProcessEnvironmentCandidate(
	ctx context.Context,
	targetDatabaseDSN string,
	authority schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate,
) (*schema56PostgresExternalAdminPlaneRuntimeRootCandidate, error) {
	files, err := schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(
		os.Environ(),
	)
	if err != nil {
		return nil, err
	}
	return newSchema56PostgresExternalAdminPlaneRuntimeRootCandidate(
		ctx,
		files,
		targetDatabaseDSN,
		authority,
	)
}
