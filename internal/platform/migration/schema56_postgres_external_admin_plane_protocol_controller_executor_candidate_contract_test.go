package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresExecutorIsFixedFailClosedWiring(t *testing.T) {
	const path = "schema56_postgres_external_admin_plane_protocol_controller_executor_candidate.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"crypto/rand",
		"subtle.ConstantTimeCompare",
		"atomic.Bool",
		"executor.poisoned.Store(true)",
		"acquireChangeLease(",
		"fenceCredentials(",
		"closeAdmission(",
		"attestPinnedAdminSessionCandidate(",
		"terminateExactControlSessionsCandidate(",
		"attestRolePasswordsNullCandidate(",
		"releaseChangeLease(",
		"failStopChangeLease(",
		"acquireCrashOwner(",
		"terminateExactCrashControlSessionsCandidate(",
		"releaseCrashOwner(",
		"executor.store.active(ctx)",
		"executor.store.openChange",
		"executor.store.recordCredentialFence",
		"executor.store.recordAdmissionClose",
		"executor.store.openCrash",
		"Never compensate or retry",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller executor lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv",
		"exec.Command",
		"database/sql",
		"CREATE TABLE",
		"ALTER ROLE",
		"GRANT ",
		"ALLOW_CONNECTIONS",
		"SetVersion(",
		"compiledCandidateTargetDescriptors",
		"pg_hba.conf",
		"pg_reload_conf",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller executor contains forbidden host/database/activation authority %q", forbidden)
		}
	}
	if strings.Count(source, "executor.host.") != 11 {
		t.Fatalf("controller executor host mutation call sites=%d", strings.Count(source, "executor.host."))
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
