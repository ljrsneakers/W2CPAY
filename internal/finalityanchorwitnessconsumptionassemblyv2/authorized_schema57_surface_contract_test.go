package finalityanchorwitnessconsumptionassemblyv2

import (
	"path/filepath"
	"sort"
	"testing"
)

var approvedAuthorityMigrationBasenamesV1 = []string{
	"000056_finality_authority_foundation.down.sql",
	"000056_finality_authority_foundation.up.sql",
	"000057_v28_exact_paid_runtime_cutover.down.sql",
	"000057_v28_exact_paid_runtime_cutover.up.sql",
}

func assertApprovedAuthorityMigrationSetV1(t *testing.T, root string) {
	t.Helper()
	var got []string
	for _, pattern := range []string{"000056*.sql", "000057*.sql"} {
		matches, err := filepath.Glob(filepath.Join(root, "migrations", pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			got = append(got, filepath.Base(match))
		}
	}
	sort.Strings(got)
	want := append([]string(nil), approvedAuthorityMigrationBasenamesV1...)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("approved authority migration cardinality drifted: got=%v want=%v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("approved authority migration set drifted: got=%v want=%v", got, want)
		}
	}
}

func approvedExactPaidProductionPathV1(relative string) bool {
	switch filepath.ToSlash(relative) {
	case "cmd/finality-exact-paid-coordinator/main.go",
		"migrations/000056_finality_authority_foundation.down.sql",
		"migrations/000056_finality_authority_foundation.up.sql",
		"migrations/000057_v28_exact_paid_runtime_cutover.down.sql",
		"migrations/000057_v28_exact_paid_runtime_cutover.up.sql":
		return true
	default:
		return false
	}
}
