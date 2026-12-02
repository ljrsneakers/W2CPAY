package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessEnvironmentIsStrictAndUnregistered(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_process_environment_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"/run/secrets/schema56_controller_manifest",
		"/run/secrets/schema56_controller_database_url",
		"/run/secrets/schema56_controller_database_ca",
		"/run/secrets/schema56_controller_server_certificate",
		"/run/secrets/schema56_controller_server_private_key",
		"/run/secrets/schema56_controller_client_ca",
		"/run/secrets/schema56_controller_client_leaf_spki_sha256",
		"/run/secrets/schema56_controller_external_authority_sha256",
		"strings.HasPrefix(name, \"PG\")",
		"strings.HasPrefix(name, \"W2CPAY_SCHEMA56_CONTROLLER_\")",
		"os.Environ()",
		"loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(files, expectedUID)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("controller environment candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv(", "os.LookupEnv(", "net.Listen(", "sql.Open(", "exec.Command",
		"ReleaseSchemaMax = 56", "Target: 56", "compiledCandidateTargetDescriptors",
		"SetVersion(", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("controller environment candidate contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
