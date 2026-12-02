package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseIsStrictAndUnregistered(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_database_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"current_setting('server_version_num')::integer >= 160000",
		"ssl_state.version = 'TLSv1.3'",
		"session_user = 'w2cpay_schema56_controller_runtime_login'",
		"current_setting('max_prepared_transactions')::integer = 0",
		"current_setting('statement_timeout') = '30s'",
		"role_state.rolconnlimit = 1",
		"membership.inherit_option",
		"NOT membership.set_option",
		"dependency.deptype IN ('a', 'o')",
		"NOT pg_catalog.has_table_privilege",
		"host_authority_v1",
		"host_acquire_change_v1",
		"host_lock_change_v1",
		"host_acquire_crash_v1",
		"host_inspect_v1",
		"record_crash_control_termination_v1",
		"pg_catalog.has_function_privilege(",
		"config.TLSConfig.InsecureSkipVerify",
		"len(config.Fallbacks) != 0",
		"database.SetMaxOpenConns(1)",
		"stdlib.OpenDB(*config.Copy())",
		"database.QueryRowContext(",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("controller database candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv(", "os.LookupEnv(", "os.Environ(", "net.Listen(", "exec.Command",
		"CREATE ROLE", "GRANT ", "ALTER ROLE", "ReleaseSchemaMax = 56", "Target: 56",
		"compiledCandidateTargetDescriptors", "SetVersion(", "ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("controller database candidate contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
