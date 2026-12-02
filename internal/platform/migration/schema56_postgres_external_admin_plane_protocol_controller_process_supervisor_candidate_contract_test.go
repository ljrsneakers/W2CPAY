package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessSupervisorIsBoundedAndUnregistered(t *testing.T) {
	shared, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_process_supervisor_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	linux, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_process_supervisor_linux_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(shared) + string(linux)
	for _, required := range []string{
		"30 * time.Second", "context.Background()", "process.shutdown(shutdownContext)",
		"signal.Notify(termination, os.Interrupt, syscall.SIGTERM)", "signal.Stop(termination)",
		"newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentProcessCandidate(",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("controller process supervisor lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"func main(", "flag.", "cobra.", "exec.Command", "ReleaseSchemaMax = 56",
		"Target: 56", "compiledCandidateTargetDescriptors", "SetVersion(", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("controller process supervisor contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
