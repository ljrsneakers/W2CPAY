package migration

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneSchema55AuditContractInventory(t *testing.T) {
	t.Parallel()
	domains := schema56PostgresAdminPlaneSchema55AuditRequirements()
	if len(domains) != 14 {
		t.Fatalf("audit domain count = %d", len(domains))
	}
	seen := make(map[string]struct{}, len(domains))
	for index, domain := range domains {
		if domain.domain == "" || domain.rawRowABI == "" ||
			domain.canonicalSort == "" || domain.refusal == "" {
			t.Fatalf("audit domain %d is incomplete: %#v", index, domain)
		}
		if _, exists := seen[domain.domain]; exists {
			t.Fatalf("duplicate audit domain %q", domain.domain)
		}
		seen[domain.domain] = struct{}{}
	}
	for _, required := range []string{
		"v2-authoritative-transfer",
		"v3-provenance-aggregation-promotion-activation",
		"competing-and-split-authority",
		"allocation-global-ownership",
		"unallocated-positive-authority",
		"invoice-funding-projection",
		"invoice-history-and-paid-generation",
		"paid-outbox-and-effect",
		"m29-finding-and-manual-review",
		"fulfillment-hold-and-ack",
		"delivery-irreversibility-and-uncertainty",
		"immutable-matching-window",
		"restore-activation-revocation-and-recovery",
	} {
		if _, exists := seen[required]; !exists {
			t.Fatalf("missing audit domain %q", required)
		}
	}
	requirements := schema56PostgresAdminPlaneSchema55AuditContractRequirements()
	if len(requirements) != 12 {
		t.Fatalf("audit contract requirement count = %d", len(requirements))
	}
	seenRequirement := make(map[string]struct{}, len(requirements))
	for _, requirement := range requirements {
		if requirement == "" {
			t.Fatal("empty audit contract requirement")
		}
		if _, exists := seenRequirement[requirement]; exists {
			t.Fatalf("duplicate audit contract requirement %q", requirement)
		}
		seenRequirement[requirement] = struct{}{}
	}
}

func TestSchema56PostgresAdminPlaneSchema55AuditContractDigest(t *testing.T) {
	t.Parallel()
	wantHash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(wantHash, schema56PostgresAdminPlaneSchema55AuditContractDomain)
	for _, requirement := range schema56PostgresAdminPlaneSchema55AuditContractRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(wantHash, requirement)
	}
	for _, domain := range schema56PostgresAdminPlaneSchema55AuditRequirements() {
		schema56PostgresAdminPlaneCrashWriteString(wantHash, domain.domain)
		schema56PostgresAdminPlaneCrashWriteString(wantHash, domain.rawRowABI)
		schema56PostgresAdminPlaneCrashWriteString(wantHash, domain.canonicalSort)
		schema56PostgresAdminPlaneCrashWriteString(wantHash, domain.refusal)
	}
	want := schema56PostgresAdminPlaneCrashHashSum(wantHash)
	got := schema56PostgresAdminPlaneSchema55AuditContractSHA256()
	if got == ([sha256.Size]byte{}) || got != want ||
		got != schema56PostgresAdminPlaneSchema55AuditContractSHA256() {
		t.Fatalf("audit contract digest = %x, want deterministic %x", got, want)
	}
}

func TestSchema56PostgresAdminPlaneSchema55AuditContractStaysUnapproved(t *testing.T) {
	t.Parallel()
	if err := schema56PostgresAdminPlaneRequireApprovedSchema55AuditContract(); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55AuditContract) {
		t.Fatalf("audit approval error = %v", err)
	}
	if schema56PostgresAdminPlaneSchema55AuditContractSHA256() == ([sha256.Size]byte{}) {
		t.Fatal("audit contract requirements digest is zero")
	}
}
