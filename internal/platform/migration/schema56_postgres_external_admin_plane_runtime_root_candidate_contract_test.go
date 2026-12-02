package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneRuntimeRootCandidateIsStrictAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_external_admin_plane_runtime_root_candidate.go"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"authorizationDatabaseURLFile string",
		"consumerPrincipalSHA256File  string",
		"externalAuthoritySHA256File  string",
		"runtime.GOOS == \"windows\"",
		"state.Mode().Perm()&0o077 != 0",
		"state.Mode()&os.ModeSymlink != 0",
		"query.Get(\"sslmode\") != \"verify-full\"",
		"query.Get(\"target_session_attrs\") != \"read-write\"",
		"authorizationIdentity.endpoint == targetIdentity.endpoint",
		"authorizationIdentity.database == targetIdentity.database",
		"authorizationIdentity.username == targetIdentity.username",
		"subtle.ConstantTimeCompare(",
		"schema56PostgresExternalAdminPlaneRuntimeConsumerLogin",
		"externalAuthorityIdentitySHA256() [sha256.Size]byte",
		"schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority",
		"schema56PostgresExternalAdminPlaneRuntimeAttestationSQL",
		"current_setting('server_version_num')::integer >= 160000",
		"pg_catalog.pg_stat_ssl",
		"pg_catalog.to_regclass('public.schema_migrations') IS NULL",
		"membership.inherit_option",
		"NOT membership.set_option",
		"dependency.deptype IN ('a', 'o')",
		"parsed.DefaultQueryExecMode = pgx.QueryExecModeExec",
		"database.SetMaxOpenConns(1)",
		"newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore(",
		"root.store.database != root.database",
		"root.condition.Wait()",
		"root.closed.Store(true)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("runtime root candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"os.Getenv(",
		"os.LookupEnv(",
		"flag.",
		"cobra.",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"SetVersion(",
		"ALLOW_CONNECTIONS true",
		"CREATE ROLE",
		"GRANT ",
		"ALTER SYSTEM",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("runtime root candidate contains forbidden activation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
