package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPrecutoverProvisionerPinsTheThreeDirectRuntimeIdentitiesV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "db", "provision-finality-exact-paid-logins.sql"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
		"migration_version <> 56 OR migration_dirty",
		"must precede Schema57",
		"NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB",
		"dependency.deptype IN ('a','o')",
		"REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC",
		"PUBLIC CONNECT must be revoked",
		"auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("pre-cutover provisioner lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"runtime_a",
		"GRANT USAGE",
		"GRANT EXECUTE",
		"GRANT CONNECT",
		"CREATE FUNCTION",
		"CREATE TABLE",
		"DROP SCHEMA",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("pre-cutover provisioner acquired forbidden authority %q", forbidden)
		}
	}
}

func TestPrecutoverProvisionerWrapperUsesThreeSeparateSecretFilesV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "deploy", "postgres", "provision-finality-exact-paid-logins.sh",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"set +x",
		"PGPASSWORD must not be inherited",
		"W2CPAY_DATABASE_FA_ADMISSION_PASSWORD_FILE",
		"W2CPAY_DATABASE_FA_FENCE_CONSUMPTION_PASSWORD_FILE",
		"W2CPAY_DATABASE_FA_EXACT_PAID_WORKFLOW_PASSWORD_FILE",
		"psql -X --set=ON_ERROR_STOP=1",
		"trap cleanup 0",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("pre-cutover provisioner wrapper lost %q", required)
		}
	}
	for _, forbidden := range []string{"candidate", "runtime_a", "--password", "PGPASSWORD=" + "$" + "{"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("pre-cutover provisioner wrapper contains forbidden %q", forbidden)
		}
	}
}
