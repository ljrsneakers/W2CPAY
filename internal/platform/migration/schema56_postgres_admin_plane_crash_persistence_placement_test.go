package migration

import (
	"crypto/sha256"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashPersistenceRequirementsAreCodeOwnedAndApproved(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneCrashPersistenceRequirements()
	refusals := schema56PostgresAdminPlaneCrashPersistenceRefusals()
	if len(requirements) != 15 || len(refusals) != 10 {
		t.Fatalf("requirements/refusals = %d/%d", len(requirements), len(refusals))
	}
	seen := make(map[string]struct{}, len(requirements)+len(refusals))
	for _, row := range append(requirements[:], refusals[:]...) {
		if row == "" {
			t.Fatal("empty crash persistence requirement")
		}
		if _, ok := seen[row]; ok {
			t.Fatalf("duplicate crash persistence requirement %q", row)
		}
		seen[row] = struct{}{}
	}
	first := schema56PostgresAdminPlaneCrashPersistenceRequirementsSHA256()
	second := schema56PostgresAdminPlaneCrashPersistenceRequirementsSHA256()
	if first == ([sha256.Size]byte{}) || first != second {
		t.Fatalf("requirements digest = %x/%x", first, second)
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement(); err != nil {
		t.Fatalf("placement approval error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashPersistenceRequirementsReturnCopies(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneCrashPersistenceRequirements()
	refusals := schema56PostgresAdminPlaneCrashPersistenceRefusals()
	requirements[0] = "caller-selected"
	refusals[0] = "caller-approved"
	if schema56PostgresAdminPlaneCrashPersistenceRequirements()[0] == requirements[0] ||
		schema56PostgresAdminPlaneCrashPersistenceRefusals()[0] == refusals[0] {
		t.Fatal("caller mutated code-owned placement inventory")
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement(); err != nil {
		t.Fatalf("caller copy mutation changed approval: %v", err)
	}
}
