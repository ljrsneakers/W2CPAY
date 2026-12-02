package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostCoordinatorProvisionerIsStandaloneLeastPrivilege(t *testing.T) {
	const path = "../../../db/provision-schema56-controller-host-coordinator.sql"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"host_authority_v1",
		"host_acquire_change_v1",
		"host_record_credential_v1",
		"host_record_admission_v1",
		"host_release_change_v1",
		"host_lock_change_v1",
		"host_acquire_crash_v1",
		"host_release_crash_v1",
		"host_inspect_v1",
		"IDLE_CLOSED",
		"CHANGE_HELD",
		"CRASH_HELD",
		"last_crash_epoch",
		"FOR UPDATE",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller host coordinator provisioner lost invariant %q", required)
		}
	}
	if strings.Count(source, "CREATE TABLE ") != 1 ||
		strings.Count(source, "CREATE FUNCTION ") != 8 ||
		strings.Count(source, "COMMIT;") != 1 {
		t.Fatal("controller host coordinator provisioner object or transaction roster changed")
	}
	for _, forbidden := range []string{
		"pg_advisory", "CREATE ROLE ", "PASSWORD", "CREATE EXTENSION",
		"CREATE DATABASE", "ALTER SYSTEM", "PREPARE TRANSACTION",
		"pg_hba.conf", "pg_reload_conf", "ALLOW_CONNECTIONS",
		"migrations/000056", "ReleaseSchemaMax",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller host coordinator provisioner contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerPostgresHostStoreUsesOnlyFixedFunctions(t *testing.T) {
	const path = "schema56_postgres_external_admin_plane_protocol_controller_postgres_host_store_candidate.go"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	for _, required := range []string{
		"sql.LevelSerializable",
		"sql.LevelRepeatableRead",
		"ReadOnly: true",
		"host_acquire_change_v1",
		"host_record_credential_v1",
		"host_record_admission_v1",
		"host_release_change_v1",
		"host_lock_change_v1",
		"host_acquire_crash_v1",
		"host_release_crash_v1",
		"host_inspect_v1",
		"rand.Read(token.raw[:])",
		"sha256.Sum256(token.raw[:])",
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("controller PostgreSQL host store lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv", "exec.Command", "CREATE TABLE", "ALTER ROLE", "GRANT ",
		"pg_advisory", "ALLOW_CONNECTIONS true", "SetVersion(",
		"compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("controller PostgreSQL host store contains forbidden authority/activation %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
