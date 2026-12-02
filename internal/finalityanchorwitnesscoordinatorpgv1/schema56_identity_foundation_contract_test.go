package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema56IdentityFoundationCreatesOnlyNoLoginOwnersAndEmptySchemasV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema56_authority_identity_foundation_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	owners := []string{
		"w2cpay_fa_intent_owner",
		"w2cpay_fa_dispatch_owner",
		"w2cpay_fa_fence_owner",
		"w2cpay_fa_admission_owner",
		"w2cpay_fa_workflow_owner",
	}
	for _, owner := range owners {
		if !strings.Contains(text, "CREATE ROLE "+owner) ||
			!strings.Contains(text, "ALTER ROLE "+owner+" SET search_path = pg_catalog") {
			t.Fatalf("Schema56 owner posture missing for %s", owner)
		}
	}
	for _, required := range []string{
		"NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE",
		"CREATE SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2",
		"CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_pg_v2",
		"CREATE SCHEMA w2cpay_finality_anchor_witness_dispatch_fence_pg_v2",
		"CREATE SCHEMA w2cpay_finality_anchor_witness_admission_pg_v2",
		"CREATE SCHEMA w2cpay_finality_anchor_witness_workflow_authority_pg_v2",
		"REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 identity foundation lost %q", required)
		}
	}
	for _, forbidden := range []string{
		" LOGIN ", "CREATE TABLE", "CREATE FUNCTION", "INSERT INTO", "GRANT ",
		"runtime_a", "PASSWORD '", "DROP SCHEMA", "apply_or_resolve",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 identity foundation acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56PgcryptoDependenciesAreOwnerOnlyAndCompleteV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema56_pgcrypto_owner_dependencies_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	var grantText strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if comment := strings.Index(line, "--"); comment >= 0 {
			line = line[:comment]
		}
		grantText.WriteString(line)
		grantText.WriteByte('\n')
	}
	for _, owner := range []string{
		"w2cpay_state_owner",
		"w2cpay_table_owner",
		"w2cpay_fa_intent_owner",
		"w2cpay_fa_dispatch_owner",
		"w2cpay_fa_fence_owner",
		"w2cpay_fa_admission_owner",
		"w2cpay_fa_workflow_owner",
	} {
		if strings.Count(grantText.String(), owner) != 2 {
			t.Fatalf("Schema56 pgcrypto dependency must grant schema and function exactly once to %s", owner)
		}
	}
	for _, required := range []string{
		"GRANT USAGE ON SCHEMA public",
		"GRANT EXECUTE ON FUNCTION public.digest(bytea, text)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 pgcrypto dependency lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"w2cpay_fa_admission_login",
		"w2cpay_fa_fence_consumption_login",
		"w2cpay_fa_exact_paid_workflow_login",
		"GRANT USAGE ON SCHEMA public TO PUBLIC",
		"GRANT EXECUTE ON FUNCTION public.digest(bytea, text) TO PUBLIC",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 pgcrypto dependency acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56AdmissionIntentDependenciesAreReadOnlyAndCompleteV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema56_admission_authority_relations_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, relation := range []string{
		"policy_roots",
		"endpoint_manifests",
		"effect_authorizations",
		"durable_intents",
	} {
		if !strings.Contains(text, "w2cpay_finality_anchor_witness_intent_pg_v2."+relation) {
			t.Fatalf("Schema56 Admission owner dependency lost %s", relation)
		}
	}
	if !strings.Contains(text, "GRANT SELECT ON TABLE") ||
		!strings.Contains(text, "TO w2cpay_fa_admission_owner") {
		t.Fatal("Schema56 Admission owner lost read-only Intent dependency grant")
	}
	for _, forbidden := range []string{
		"GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT TRUNCATE",
		"TO w2cpay_fa_admission_login",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 Admission owner dependency acquired forbidden surface %q", forbidden)
		}
	}
}
