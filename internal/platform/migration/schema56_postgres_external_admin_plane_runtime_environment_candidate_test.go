package migration

import (
	"errors"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneRuntimeEnvironmentMapsOnlyFixedSecretFiles(t *testing.T) {
	t.Parallel()
	valid := []string{
		"PATH=/usr/bin:/bin",
		schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment + "=" +
			schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath,
		schema56PostgresExternalAdminPlaneRuntimeConsumerSHAFileEnvironment + "=" +
			schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath,
		schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment + "=" +
			schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath,
	}
	files, err := schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(valid)
	if err != nil {
		t.Fatal(err)
	}
	if files.authorizationDatabaseURLFile !=
		schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath ||
		files.consumerPrincipalSHA256File !=
			schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath ||
		files.externalAuthoritySHA256File !=
			schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath {
		t.Fatal("runtime environment did not map the exact fixed secret files")
	}

	cases := []struct {
		name        string
		environment []string
	}{
		{name: "empty", environment: nil},
		{name: "malformed", environment: append(valid, "BROKEN")},
		{name: "duplicate", environment: append(valid,
			schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment+"="+
				schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath)},
		{name: "missing", environment: valid[:3]},
		{name: "custom path", environment: replaceSchema56RuntimeEnvironmentValue(
			valid,
			schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment,
			"/tmp/authorization-url",
		)},
		{name: "direct DSN", environment: append(valid,
			"W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL=postgres://forbidden")},
		{name: "unknown schema56 variable", environment: append(valid,
			"W2CPAY_SCHEMA56_EXTERNAL_UNREVIEWED_FILE=/run/secrets/unreviewed")},
		{name: "libpq password", environment: append(valid, "PGPASSWORD=forbidden")},
		{name: "libpq service", environment: append(valid, "PGSERVICE=forbidden")},
		{name: "libpq options", environment: append(valid, "PGOPTIONS=-c role=postgres")},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			_, mapErr := schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(
				testCase.environment,
			)
			if !errors.Is(mapErr, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate) {
				t.Fatalf("mapping error = %v", mapErr)
			}
		})
	}
}

func replaceSchema56RuntimeEnvironmentValue(
	environment []string,
	name string,
	value string,
) []string {
	replaced := append([]string(nil), environment...)
	for index, assignment := range replaced {
		if len(assignment) > len(name) && assignment[:len(name)+1] == name+"=" {
			replaced[index] = name + "=" + value
			return replaced
		}
	}
	return replaced
}
