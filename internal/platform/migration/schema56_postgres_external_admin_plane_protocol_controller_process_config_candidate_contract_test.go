package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigIsStrictAndUnregistered(t *testing.T) {
	t.Parallel()
	shared, err := os.ReadFile(
		"schema56_postgres_external_admin_plane_protocol_controller_process_config_candidate.go",
	)
	if err != nil {
		t.Fatal(err)
	}
	linux, err := os.ReadFile(
		"schema56_postgres_external_admin_plane_protocol_controller_process_config_candidate_linux.go",
	)
	if err != nil {
		t.Fatal(err)
	}
	text := string(shared) + string(linux)
	for _, required := range []string{
		"w2cpay.schema56-controller-process-config.v1",
		"w2cpay_schema56_controller_runtime_login",
		"expectedUID == 0",
		"filepath.IsAbs(path)",
		"filepath.Clean(path) != path",
		"unix.O_NOFOLLOW",
		"before.Uid != expectedUID",
		"before.Mode&0o777 != 0o600",
		"before.Nlink != 1",
		"before.Dev != after.Dev",
		"before.Ino != after.Ino",
		"decoder.DisallowUnknownFields()",
		"!bytes.Equal(raw, canonical)",
		"ip.IsUnspecified()",
		"query.Get(\"sslmode\") != \"verify-full\"",
		"query.Get(\"target_session_attrs\") != \"read-write\"",
		"schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(runtimeConfig)",
		"schema56PostgresExternalAdminPlaneWipeBytes(privateKeyRaw)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("controller process config lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv(",
		"os.LookupEnv(",
		"os.Environ(",
		"net.Listen(",
		"sql.Open(",
		"exec.Command",
		"syscall.Flock",
		"pg_advisory_lock",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("controller process config contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
