package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolRootCandidateIsFailClosedAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_external_admin_plane_protocol_root_candidate.go"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"schema56PostgresExternalAdminPlaneProtocolTransportCandidate interface",
		"acquireChangeLease(",
		"acquireCrashRecoveryOwner(",
		"releaseMaintainingClosedAdmission(context.Context) error",
		"failStop(context.Context) error",
		"schema56PostgresExternalAdminPlaneProtocolCredentialInFlight",
		"schema56PostgresExternalAdminPlaneProtocolHBAFenced",
		"schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested",
		"protocolViolation := phase != schema56PostgresExternalAdminPlaneProtocolPasswordNullAttested",
		"root.finishProtocolOperation(true)",
		"context.WithoutCancel(",
		"schema56PostgresExternalAdminPlaneProtocolReleaseTimeout",
		"subtle.ConstantTimeCompare(",
		"root.poisoned = true",
		"panic(panicValue)",
		"schema56PostgresExternalAdminPlaneProtocolReadTransportIdentity(",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("protocol root candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"database/sql",
		"net/http",
		"os.Getenv(",
		"os.LookupEnv(",
		"os.Environ(",
		"exec.Command",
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
			t.Fatalf("protocol root candidate contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
