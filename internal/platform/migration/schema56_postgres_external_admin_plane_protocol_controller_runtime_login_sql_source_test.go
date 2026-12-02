package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeLoginSQLIsTwoPhaseAndUnregistered(t *testing.T) {
	const path = "../../../db/provision-schema56-controller-runtime-login.sql"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"W2CPAY_SCHEMA56_CONTROLLER_RUNTIME_PASSWORD",
		"password_encryption = 'scram-sha-256'",
		"pg_try_advisory_lock(1465012048, 5601)",
		"-- Phase F:",
		"PASSWORD NULL",
		"REVOKE ALL PRIVILEGES ON DATABASE",
		"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA",
		"pg_terminate_backend(target.pid, 5000)",
		"pg_prepared_xacts",
		"-- Phase A:",
		"WITH ADMIN FALSE, INHERIT TRUE, SET FALSE",
		"rolpassword LIKE 'SCRAM-SHA-256$%'",
		"role_state.rolconnlimit = 1",
		"dependency.deptype IN ('a','o')",
		"host_authority_v1",
		"host_acquire_change_v1",
		"host_lock_change_v1",
		"host_acquire_crash_v1",
		"host_inspect_v1",
		"record_crash_control_termination_v1",
		"SCHEMA56_CONTROLLER_RUNTIME_LOGIN_ACTIVE|LOGIN=1|MEMBERSHIP=1|OWNER_LOGIN=0|SCRAM=1|CONNECTION_LIMIT=1",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller runtime LOGIN SQL lost invariant %q", required)
		}
	}
	if strings.Count(source, "CREATE ROLE w2cpay_schema56_controller_runtime_login") != 1 ||
		strings.Count(source, "COMMIT;") != 2 ||
		strings.Count(source, "ALTER ROLE w2cpay_schema56_controller_runtime_login LOGIN;") != 1 {
		t.Fatal("controller runtime LOGIN SQL phase or identity roster changed")
	}
	for _, forbidden := range []string{
		"CREATE ROLE w2cpay_schema56_controller_owner",
		"CREATE ROLE w2cpay_schema56_controller_runtime\n",
		"CREATE ROLE w2cpay_schema56_controller_auditor",
		"CREATE DATABASE", "ALTER SYSTEM", "PREPARE TRANSACTION",
		"migrations/000056", "ALLOW_CONNECTIONS", "ReleaseSchemaMax",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller runtime LOGIN SQL contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
