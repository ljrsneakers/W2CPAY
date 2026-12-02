package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56ExternalAuthorizationProvisionerIsStandaloneLeastPrivilegeAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "../../../db/provision-schema56-external-authorization.sql"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"Schema56 external authorization control must not share the W2CPAY application database",
		"CREATE ROLE w2cpay_schema56_control_owner",
		"CREATE ROLE w2cpay_schema56_authorization_issuer",
		"CREATE ROLE w2cpay_schema56_authorization_consumer",
		"CREATE ROLE w2cpay_schema56_authorization_auditor",
		"NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
		"CREATE SCHEMA w2cpay_schema56_control AUTHORIZATION w2cpay_schema56_control_owner",
		"request_id bytea NOT NULL UNIQUE",
		"process_death_authorization_four_party_separation",
		"process_death_authorization_consumption_pair",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"AND (SELECT count(*) FROM candidate) = 1",
		"GRANT INSERT (",
		"TO w2cpay_schema56_authorization_issuer",
		"TO w2cpay_schema56_authorization_consumer",
		"w2cpay_schema56_authorization_auditor",
		"LOGIN_CREATED=0",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("external authorization provisioner lost invariant %q", required)
		}
	}
	if strings.Count(text, "CREATE ROLE w2cpay_schema56_") != 4 ||
		strings.Count(text, "CREATE TABLE ") != 1 || strings.Count(text, "CREATE FUNCTION ") != 1 {
		t.Fatal("external authorization provisioner object roster changed")
	}
	for _, forbidden := range []string{
		"CREATE ROLE w2cpay_schema56_control_owner LOGIN",
		"CREATE ROLE w2cpay_schema56_authorization_issuer LOGIN",
		"CREATE ROLE w2cpay_schema56_authorization_consumer LOGIN",
		"CREATE ROLE w2cpay_schema56_authorization_auditor LOGIN",
		"GRANT ALL", "GRANT CREATE", "TO PUBLIC", "public.schema_migrations(",
		"000056", "ALTER SYSTEM", "COPY ", "dblink", "postgres_fdw",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("external authorization provisioner contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56ExternalAuthorizationProvisioningSecurityFixtureIsReadOnlyOutsideOwnedRow(t *testing.T) {
	t.Parallel()
	path := "../../../tests/sql/034_schema56_external_authorization_provisioning_security.sql"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"external authorization role attributes are unsafe",
		"consumer privilege boundary is unsafe",
		"issuer can read, mutate, or preconsume authorization",
		"auditor privilege boundary is unsafe",
		"SET ROLE w2cpay_schema56_authorization_issuer",
		"SET ROLE w2cpay_schema56_authorization_consumer",
		"SET ROLE w2cpay_schema56_authorization_auditor",
		"REPLAY_REFUSED=1",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("external authorization security fixture lost invariant %q", required)
		}
	}
}

func TestSchema56ExternalAuthorizationLoginProvisionerIsTwoPhaseFailClosedAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "../../../db/provision-schema56-external-authorization-logins.sql"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"W2CPAY_SCHEMA56_AUTHORIZATION_ISSUER_PASSWORD",
		"W2CPAY_SCHEMA56_AUTHORIZATION_CONSUMER_PASSWORD",
		"W2CPAY_SCHEMA56_AUTHORIZATION_AUDITOR_PASSWORD",
		"Schema56 external authorization database passwords must be distinct",
		"pg_try_advisory_lock(1465012048, 56)",
		"PASSWORD NULL VALID UNTIL ''infinity''",
		"REVOKE ALL ON SCHEMA w2cpay_schema56_control",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
		"pg_terminate_backend(target.pid, 5000)",
		"Schema56 external authorization old-session barrier is incomplete",
		"a Schema56 external authorization LOGIN owns an object or has a direct ACL",
		"WITH ADMIN FALSE, INHERIT TRUE, SET FALSE",
		"SCRAM-SHA-256$%",
		"OWNER_LOGIN=0",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("external authorization LOGIN provisioner lost invariant %q", required)
		}
	}
	if strings.Count(text, "COMMIT;") != 2 {
		t.Fatalf("external authorization LOGIN provisioner has %d commits, want phase F + phase A", strings.Count(text, "COMMIT;"))
	}
	phaseFCommit := strings.Index(text, "COMMIT;")
	termination := strings.Index(text, "pg_terminate_backend(target.pid, 5000)")
	phaseA := strings.Index(text, "-- Phase A:")
	loginActivation := strings.Index(text, "ALTER ROLE w2cpay_schema56_authorization_issuer_login LOGIN;")
	if phaseFCommit < 0 || termination <= phaseFCommit || phaseA <= termination || loginActivation <= phaseA {
		t.Fatal("external authorization credential phase ordering changed")
	}
	for _, forbidden := range []string{
		"ALTER ROLE w2cpay_schema56_control_owner LOGIN",
		"GRANT w2cpay_schema56_control_owner",
		"public.schema_migrations(",
		"000056",
		"ALTER SYSTEM",
		"CREATE DATABASE",
		"CREATE EXTENSION",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("external authorization LOGIN provisioner contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56ExternalAuthorizationLoginSecurityFixtureExercisesExactCapabilities(t *testing.T) {
	t.Parallel()
	path := "../../../tests/sql/035_schema56_external_authorization_login_security.sql"
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"external authorization LOGIN attributes or SCRAM credentials are unsafe",
		"external authorization LOGIN membership is not exact 1:1",
		"SET ROLE w2cpay_schema56_authorization_issuer_login",
		"issuer unexpectedly read authorization rows",
		"SET ROLE w2cpay_schema56_authorization_consumer_login",
		"consumer unexpectedly used direct UPDATE",
		"SET ROLE w2cpay_schema56_authorization_auditor_login",
		"auditor unexpectedly executed consume function",
		"SCHEMA56_EXTERNAL_AUTHORIZATION_LOGIN_SECURITY_OK",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("external authorization LOGIN security fixture lost invariant %q", required)
		}
	}
}
