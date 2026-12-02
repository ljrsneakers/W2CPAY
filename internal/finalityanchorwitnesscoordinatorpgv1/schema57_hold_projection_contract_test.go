package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57HoldProjectionDerivesPristineLifecycleOwnerOnlyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_hold_projection_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_v28_exact_paid_hold_creation_v1(",
		"p_owner_time + INTERVAL '24 hours'",
		"'^fack_[0-9a-f]{64}$'",
		"pg_catalog.count(DISTINCT identity) = 4",
		"'HOLD_PENDING'",
		"_v28_exact_paid_int64_v1(1)",
		"RAISE EXCEPTION 'invalid V28 exact-paid Hold creation projection'",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 Hold source lost %q", required)
		}
	}
	if got := strings.Count(text, "_v28_exact_paid_null_v1()"); got != 11 {
		t.Fatalf("Schema57 Hold source has %d canonical NULL fields; want 11", got)
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"GRANT EXECUTE",
		"GRANT USAGE",
		"INSERT INTO",
		"UPDATE ",
		"DELETE FROM",
		"DROP ",
		"runtime_a",
		"CREATE OR REPLACE FUNCTION",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 Hold source acquired forbidden surface %q", forbidden)
		}
	}
}
