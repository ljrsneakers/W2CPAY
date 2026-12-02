package finalityanchorwitnessdispatchpgv2

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCandidateSQLFreezesOwnershipTimeoutAndLockOrderV2(t *testing.T) {
	repositoryRoot := filepath.Dir(filepath.Dir(packageDirectoryFixtureV2(t)))
	path := filepath.Join(
		repositoryRoot, "tests", "candidates", "finality_anchor_witness_dispatch_pg_v2", "candidate.sql",
	)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	required := []string{
		"CREATE ROLE w2cpay_fa_witness_dispatch_pg_v2_owner",
		"NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
		"_lock_dispatch_authority_rows_v2",
		"_lock_dispatch_durable_rows_v2",
		"SET search_path = pg_catalog",
		"set_config('lock_timeout', '3s', true)",
		"set_config('statement_timeout', '4s', true)",
		"set_config('idle_in_transaction_session_timeout', '70s', true)",
		"current_principal_binding_sha256 text",
		"immutable_current_client_spki_mappings",
		"has_database_privilege(session_user, current_database(), 'TEMP')",
		"membership.member = dispatch_owner.oid OR membership.roleid = dispatch_owner.oid",
	}
	for _, value := range required {
		if !strings.Contains(sql, value) {
			t.Fatalf("candidate SQL lost %q", value)
		}
	}

	runtime := strings.Index(sql, "_assert_dispatch_runtime_v2(")
	barrier := strings.LastIndex(sql[:strings.Index(sql, "RETURN QUERY SELECT")], "_lock_creation_v2(")
	authority := strings.LastIndex(sql[:strings.Index(sql, "RETURN QUERY SELECT")], "_lock_dispatch_authority_rows_v2(")
	mapping := strings.Index(sql, "SELECT * INTO current_mapping")
	durable := strings.LastIndex(sql[:strings.Index(sql, "RETURN QUERY SELECT")], "_lock_dispatch_durable_rows_v2(")
	if runtime < 0 || barrier <= runtime || authority <= barrier || mapping <= authority || durable <= mapping {
		t.Fatalf("candidate lock order drifted: runtime=%d barrier=%d authority=%d mapping=%d durable=%d",
			runtime, barrier, authority, mapping, durable)
	}
	if strings.Contains(sql, "GRANT UPDATE ON") || strings.Contains(sql, "GRANT INSERT ON") ||
		strings.Contains(sql, "GRANT DELETE ON") {
		t.Fatal("dispatch owner gained base DML grant")
	}

	migrationHits := []string{}
	migrationRoot := filepath.Join(repositoryRoot, "migrations")
	err = filepath.WalkDir(migrationRoot, func(candidate string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		content, readErr := os.ReadFile(candidate)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(content), CandidateSchemaV2) {
			migrationHits = append(migrationHits, candidate)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(migrationHits) != 1 || filepath.Base(migrationHits[0]) != "000056_finality_authority_foundation.up.sql" {
		t.Fatalf("approved dispatch authority migration set drifted: %v", migrationHits)
	}
}
