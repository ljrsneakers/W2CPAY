package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerSessionLedgerProvisionerIsStandaloneLeastPrivilege(t *testing.T) {
	const path = "../../../db/provision-schema56-controller-session-ledger.sql"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"operation_journal_v1",
		"session_authority_v1",
		"session_ledger_v1",
		"open_change_session_v1",
		"record_credential_fence_v1",
		"record_admission_close_v1",
		"release_change_session_v1",
		"reserve_crash_session_v1",
		"bind_crash_evidence_v1",
		"record_crash_control_termination_v1",
		"release_crash_session_v1",
		"inspect_active_session_v1",
		"resolve_session_v1",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"CHANGE_SUPERSEDED",
		"CRASH_SUPERSEDED",
		"FOR UPDATE",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller session ledger provisioner lost invariant %q", required)
		}
	}
	if strings.Count(source, "CREATE TABLE ") != 2 ||
		strings.Count(source, "CREATE FUNCTION ") != 10 ||
		strings.Count(source, "COMMIT;") != 1 {
		t.Fatal("controller session ledger provisioner object or transaction roster changed")
	}
	for _, forbidden := range []string{
		"CREATE ROLE ",
		"PASSWORD",
		"CREATE EXTENSION",
		"CREATE DATABASE",
		"ALTER SYSTEM",
		"PREPARE TRANSACTION",
		"pg_hba.conf",
		"pg_reload_conf",
		"ALLOW_CONNECTIONS",
		"migrations/000056",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller session ledger provisioner contains forbidden authority %q", forbidden)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreUsesOnlyFixedFunctions(t *testing.T) {
	const path = "schema56_postgres_external_admin_plane_protocol_controller_postgres_session_store_candidate.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"sql.LevelSerializable",
		"sql.LevelRepeatableRead",
		"ReadOnly:  true",
		"open_change_session_v1",
		"record_credential_fence_v1",
		"record_admission_close_v1",
		"reserve_crash_session_v1",
		"bind_crash_evidence_v1",
		"record_crash_control_termination_v1",
		"inspect_active_session_v1",
		"schema56PostgresExternalAdminPlaneNewLeaseEvidence",
		"schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller PostgreSQL session store lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv",
		"exec.Command",
		"CREATE TABLE",
		"ALTER ROLE",
		"GRANT ",
		"ALLOW_CONNECTIONS true",
		"SetVersion(",
		"compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller PostgreSQL session store contains forbidden authority/activation %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
