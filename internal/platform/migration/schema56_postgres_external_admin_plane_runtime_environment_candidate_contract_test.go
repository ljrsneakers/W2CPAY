package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneRuntimeEnvironmentCandidateIsUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_external_admin_plane_runtime_environment_candidate.go"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE",
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE",
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE",
		"/run/secrets/schema56_external_authorization_database_url",
		"/run/secrets/schema56_external_authorization_consumer_principal_sha256",
		"/run/secrets/schema56_external_authority_sha256",
		"strings.HasPrefix(name, \"PG\")",
		"strings.HasPrefix(name, \"W2CPAY_SCHEMA56_EXTERNAL_\")",
		"os.Environ()",
		"newSchema56PostgresExternalAdminPlaneRuntimeRootCandidate(",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runtime environment mapping lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv(",
		"os.LookupEnv(",
		"flag.",
		"cobra.",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"SetVersion(",
		"ALLOW_CONNECTIONS true",
		"CREATE ROLE",
		"GRANT ",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("runtime environment mapping contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
