package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57RuntimeHealthEntriesAreRoleIsolatedReadOnlyBindingsV1(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	path := filepath.Join(
		filepath.Dir(file),
		"..",
		"finalityauthoritysql",
		"schema57_v28_exact_paid_runtime_health_v1.sql",
	)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	required := []string{
		"w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(",
		"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(",
		"w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(",
		"._assert_runtime_v2(",
		"._assert_fence_runtime_v2(",
		"._assert_v28_exact_paid_runtime_v1(expected_business_root_id)",
		"SECURITY DEFINER",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC,",
	}
	for _, marker := range required {
		if !strings.Contains(source, marker) {
			t.Fatalf("runtime health source lost %q", marker)
		}
	}
	if strings.Count(source, "CREATE FUNCTION") != 3 ||
		strings.Count(source, "RETURNS boolean") != 3 ||
		strings.Contains(source, "GRANT EXECUTE") ||
		strings.Contains(source, "INSERT INTO") ||
		strings.Contains(source, "UPDATE ") ||
		strings.Contains(source, "DELETE FROM") {
		t.Fatal("runtime health source acquired mutation or pre-cutover grant surface")
	}
}
