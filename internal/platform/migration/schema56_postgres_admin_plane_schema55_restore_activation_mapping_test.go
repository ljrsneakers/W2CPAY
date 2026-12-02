package migration

import (
	"crypto/sha256"
	"testing"
)

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationMappingIsCodeOwnedAndApproved(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements()
	refusals := schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals()
	if len(requirements) != 17 || len(refusals) != 15 {
		t.Fatalf("requirements/refusals = %d/%d", len(requirements), len(refusals))
	}
	seen := make(map[string]struct{}, len(requirements)+len(refusals))
	for _, row := range append(requirements[:], refusals[:]...) {
		if row == "" {
			t.Fatal("empty restore/activation mapping requirement")
		}
		if _, exists := seen[row]; exists {
			t.Fatalf("duplicate restore/activation mapping row %q", row)
		}
		seen[row] = struct{}{}
	}
	first := schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256()
	second := schema56PostgresAdminPlaneSchema55RestoreActivationMappingSHA256()
	if first == ([sha256.Size]byte{}) || first != second {
		t.Fatalf("mapping digest = %x/%x", first, second)
	}
	if err := schema56PostgresAdminPlaneRequireApprovedSchema55RestoreActivationMapping(); err != nil {
		t.Fatalf("mapping approval error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationMappingReturnsCopies(t *testing.T) {
	t.Parallel()
	requirements := schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements()
	refusals := schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals()
	requirements[0] = "caller-selected"
	refusals[0] = "caller-approved"
	if schema56PostgresAdminPlaneSchema55RestoreActivationMappingRequirements()[0] == requirements[0] ||
		schema56PostgresAdminPlaneSchema55RestoreActivationMappingRefusals()[0] == refusals[0] {
		t.Fatal("caller mutated code-owned restore/activation mapping inventory")
	}
}
