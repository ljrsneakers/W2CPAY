package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerOwnedProcessIsStrictAndUnregistered(t *testing.T) {
	t.Parallel()
	shared, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_process_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	linux, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_process_current_linux_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(shared) + string(linux)
	for _, required := range []string{
		"openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(",
		"net.ListenConfig{}",
		"listener.Addr().String() != config.listenAddress",
		"newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(",
		"if err := process.composition.shutdown(ctx); err != nil",
		"if err := process.listener.Close(); err != nil",
		"if err := process.database.Close(); err != nil",
		"effectiveUID := os.Geteuid()",
		"effectiveUID <= 0",
		"loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigFromEnvironmentCandidate(",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("controller process candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"flag.", "cobra.", "exec.Command", "syscall.Flock", "pg_advisory_lock",
		"ReleaseSchemaMax = 56", "Target: 56", "compiledCandidateTargetDescriptors",
		"SetVersion(", "ALLOW_CONNECTIONS true", "CREATE ROLE", "GRANT ",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("controller process candidate contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
