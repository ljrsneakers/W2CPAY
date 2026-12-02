package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerJournalProvisionerIsStandaloneLeastPrivilege(t *testing.T) {
	const path = "../../../db/provision-schema56-controller-journal.sql"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"max_prepared_transactions",
		"w2cpay_schema56_controller_owner",
		"w2cpay_schema56_controller_runtime",
		"w2cpay_schema56_controller_auditor",
		"operation_journal_v1",
		"claim_operation_v1",
		"commit_operation_v1",
		"resolve_operation_v1",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
		"NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
		"ON CONFLICT (request_id) DO NOTHING",
		"FOR UPDATE",
		"'PENDING'",
		"'COMMITTED'",
		"'NOT_COMMITTED'",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller journal provisioner lost invariant %q", required)
		}
	}
	if strings.Count(source, "CREATE ROLE ") != 3 ||
		strings.Count(source, "CREATE TABLE ") != 1 ||
		strings.Count(source, "CREATE FUNCTION ") != 3 ||
		strings.Count(source, "COMMIT;") != 1 {
		t.Fatal("controller journal provisioner object or transaction roster changed")
	}
	if strings.Count(source, "'ATTEST_PASSWORD_NULL'") != 2 {
		t.Fatal("controller journal password-null operation whitelist changed")
	}
	if strings.Count(source, "'ATTEST_PINNED_ADMIN_SESSION'") != 2 {
		t.Fatal("controller journal pinned-administrator operation whitelist changed")
	}
	if strings.Count(source, "'TERMINATE_CONTROL_SESSIONS'") != 2 {
		t.Fatal("controller journal exact control-session termination whitelist changed")
	}
	if strings.Count(source, "'TERMINATE_CRASH_CONTROL_SESSIONS'") != 2 {
		t.Fatal("controller journal exact crash control-session termination whitelist changed")
	}
	authoritySource := strings.ReplaceAll(source, "'ATTEST_PASSWORD_NULL'", "")
	for _, forbidden := range []string{
		"CREATE ROLE w2cpay_schema56_controller_runtime LOGIN",
		"PASSWORD",
		"CREATE EXTENSION",
		"CREATE DATABASE",
		"ALTER SYSTEM",
		"PREPARE TRANSACTION",
		"migrations/000056",
		"ALLOW_CONNECTIONS",
	} {
		if strings.Contains(authoritySource, forbidden) {
			t.Fatalf("controller journal provisioner contains forbidden authority %q", forbidden)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresJournalUsesOnlyFixedControllerFunctions(t *testing.T) {
	const path = "schema56_postgres_external_admin_plane_protocol_controller_postgres_journal_candidate.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"sql.LevelSerializable",
		"sql.LevelRepeatableRead",
		"ReadOnly:  true",
		"claim_operation_v1",
		"commit_operation_v1",
		"resolve_operation_v1",
		"schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller PostgreSQL journal lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv",
		"exec.Command",
		"CREATE TABLE",
		"ALTER ROLE",
		"GRANT ",
		"ALLOW_CONNECTIONS",
		"SetVersion(",
		"ReleaseSchemaMax",
		"compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller PostgreSQL journal contains forbidden authority/activation %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
