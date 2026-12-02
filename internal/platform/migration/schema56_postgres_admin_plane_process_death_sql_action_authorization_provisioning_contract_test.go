package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56ProcessDeathSQLActionAuthorizationProvisionerIsSeparateLeastPrivilegeAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "../../../db/provision-schema56-external-sql-action-authorization.sql"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"must not share the W2CPAY application database",
		"requires the external authorization base",
		"process_death_sql_action_authorizations_v1",
		"observation_sha256 bytea NOT NULL",
		"action smallint NOT NULL",
		"action IN (1, 2, 3)",
		"expires_at_unix - requested_at_unix <= 120",
		"process_death_sql_action_authorization_four_party_separation",
		"process_death_sql_action_authorization_consumption_pair",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"AND (SELECT count(*) FROM candidate) = 1",
		"TO w2cpay_schema56_authorization_issuer",
		"TO w2cpay_schema56_authorization_consumer",
		"w2cpay_schema56_authorization_auditor",
		"ROLES_CREATED=0|TABLES=1|FUNCTIONS=1",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("SQL action authorization provisioner lost invariant %q", required)
		}
	}
	if strings.Count(text, "CREATE ROLE ") != 0 || strings.Count(text, "CREATE TABLE ") != 1 ||
		strings.Count(text, "CREATE FUNCTION ") != 1 || strings.Count(text, "COMMIT;") != 1 {
		t.Fatal("SQL action authorization provisioner object roster changed")
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "ALTER ROLE", "GRANT ALL", "GRANT CREATE", "TO PUBLIC",
		"public.schema_migrations(", "ALTER SYSTEM", "COPY ", "dblink", "postgres_fdw",
		"UPDATE public.schema_migrations", "000056",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("SQL action authorization provisioner contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56ProcessDeathSQLActionAuthorizationSecurityFixtureExercisesExactRoles(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("../../../tests/sql/036_schema56_external_sql_action_authorization_security.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"SQL action authorization role attributes are unsafe",
		"issuer boundary is unsafe",
		"consumer boundary is unsafe",
		"auditor boundary is unsafe",
		"SET ROLE w2cpay_schema56_authorization_consumer",
		"invalid consume unexpectedly succeeded",
		"SCHEMA56_EXTERNAL_SQL_ACTION_AUTHORIZATION_SECURITY_OK|1",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("SQL action authorization security fixture lost invariant %q", required)
		}
	}
}
