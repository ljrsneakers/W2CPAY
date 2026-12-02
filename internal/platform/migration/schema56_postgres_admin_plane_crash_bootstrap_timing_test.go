package migration

import (
	"crypto/sha256"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashBootstrapTimingIsCodeOwnedAndApproved(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneCrashBootstrapTimingRequirements()
	refusals := schema56PostgresAdminPlaneCrashBootstrapTimingRefusals()
	if len(requirements) != 15 || len(refusals) != 12 {
		t.Fatalf("requirements/refusals = %d/%d", len(requirements), len(refusals))
	}
	seen := make(map[string]struct{}, len(requirements)+len(refusals))
	for _, row := range append(requirements[:], refusals[:]...) {
		if row == "" {
			t.Fatal("empty bootstrap timing row")
		}
		if _, ok := seen[row]; ok {
			t.Fatalf("duplicate bootstrap timing row %q", row)
		}
		seen[row] = struct{}{}
	}
	first := schema56PostgresAdminPlaneCrashBootstrapTimingRequirementsSHA256()
	second := schema56PostgresAdminPlaneCrashBootstrapTimingRequirementsSHA256()
	if first == ([sha256.Size]byte{}) || first != second {
		t.Fatalf("bootstrap timing digest = %x/%x", first, second)
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming(); err != nil {
		t.Fatalf("bootstrap timing approval error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashBootstrapTimingRejectsEveryShortcut(t *testing.T) {
	t.Parallel()
	for _, shortcut := range schema56PostgresAdminPlaneCrashBootstrapTimingRefusals() {
		if shortcut == "" {
			t.Fatal("empty bootstrap shortcut")
		}
	}
	requirements := schema56PostgresAdminPlaneCrashBootstrapTimingRequirements()
	refusals := schema56PostgresAdminPlaneCrashBootstrapTimingRefusals()
	requirements[0] = "caller-base"
	refusals[0] = "caller-shortcut"
	if schema56PostgresAdminPlaneCrashBootstrapTimingRequirements()[0] == requirements[0] ||
		schema56PostgresAdminPlaneCrashBootstrapTimingRefusals()[0] == refusals[0] {
		t.Fatal("caller mutated code-owned bootstrap timing inventory")
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming(); err != nil {
		t.Fatalf("caller copy mutation changed approval: %v", err)
	}
}
