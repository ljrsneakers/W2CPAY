package migration

import (
	"path/filepath"
	"sort"
	"testing"
)

func assertApprovedSchema56FoundationMigrations(t *testing.T, matches []string) {
	t.Helper()
	got := make([]string, 0, len(matches))
	for _, match := range matches {
		got = append(got, filepath.Base(match))
	}
	sort.Strings(got)
	want := []string{
		"000056_finality_authority_foundation.down.sql",
		"000056_finality_authority_foundation.up.sql",
	}
	if len(got) != len(want) {
		t.Fatalf("approved Schema56 foundation migration cardinality drifted: got=%v want=%v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("approved Schema56 foundation migration set drifted: got=%v want=%v", got, want)
		}
	}
}
