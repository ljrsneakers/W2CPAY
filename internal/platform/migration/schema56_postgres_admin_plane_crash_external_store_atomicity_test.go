package migration

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashExternalStoreAtomicityIsCodeOwnedAndUnapproved(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements()
	refusals := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals()
	if len(requirements) != 16 || len(refusals) != 12 {
		t.Fatalf("requirements/refusals = %d/%d", len(requirements), len(refusals))
	}
	seen := make(map[string]struct{}, len(requirements)+len(refusals))
	for _, row := range append(requirements[:], refusals[:]...) {
		if row == "" {
			t.Fatal("empty external-store atomicity row")
		}
		if _, ok := seen[row]; ok {
			t.Fatalf("duplicate external-store atomicity row %q", row)
		}
		seen[row] = struct{}{}
	}
	first := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirementsSHA256()
	second := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirementsSHA256()
	if first == ([sha256.Size]byte{}) || first != second {
		t.Fatalf("external-store requirements digest = %x/%x", first, second)
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity(); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashExternalStoreAtomicity,
	) {
		t.Fatalf("external-store approval error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashExternalStoreAtomicityRejectsEveryCommitOrdering(t *testing.T) {
	t.Parallel()
	refusals := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals()
	for index, sequence := range refusals {
		if sequence == "" {
			t.Fatalf("empty refusal %d", index)
		}
		if err := schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity(); !errors.Is(
			err, errSchema56PostgresAdminPlaneCrashExternalStoreAtomicity,
		) {
			t.Fatalf("sequence %q was approved: %v", sequence, err)
		}
	}
	requirements := schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements()
	requirements[0] = "caller-operation"
	refusals[0] = "caller-success"
	if schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements()[0] == requirements[0] ||
		schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals()[0] == refusals[0] {
		t.Fatal("caller mutated code-owned external-store atomicity inventory")
	}
}
