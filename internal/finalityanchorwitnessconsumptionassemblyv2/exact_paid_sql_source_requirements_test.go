package finalityanchorwitnessconsumptionassemblyv2

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidSQLSourceRequirementsRemainCodeOwnedAndUnapprovedV1(t *testing.T) {
	requirements := exactPaidSQLSourceRequirementsV1()
	refusals := exactPaidSQLSourceRefusalsV1()
	if len(requirements) != 15 || len(refusals) != 14 {
		t.Fatalf("unexpected exact-paid SQL source contract cardinality: requirements=%d refusals=%d", len(requirements), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(requirements, refusals...) {
		if strings.TrimSpace(value) != value || value == "" || seen[value] {
			t.Fatalf("noncanonical or duplicate exact-paid SQL source contract row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidSQLSourceRequirementsSHA256V1(), "6227e418d8477cf816e4e1a3c7c6c1d8a008efa938c27201e84b2b57f2c9cb52"; got != want {
		t.Fatalf("exact-paid SQL source requirement digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("requirements gate incorrectly approved an exact-paid SQL source")
	}

	requirements[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidSQLSourceRequirementsV1()[0] == "caller-mutation" || exactPaidSQLSourceRefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned SQL source requirement inventory")
	}
}

func TestExactPaidFacadeCallerIsNarrowAndReservedMigrationsRemainAbsentV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, migration := range []struct {
		path   string
		sha256 string
		facts  []string
	}{
		{
			path:   "000028_finalized_payment_matcher.up.sql",
			sha256: "1e7806e937bfea872f69568079ade9db03b09488b90086aa3cde521657263e83",
			facts: []string{
				"CREATE FUNCTION payments.process_finalized_tron_exact_matches_v1(",
				"GRANT EXECUTE ON FUNCTION\n    chain.process_pending_finality_for_matcher_v1(integer),\n    payments.process_finalized_tron_exact_matches_v1(integer)\nTO w2cpay_matcher;",
			},
		},
		{
			path:   "000034_fulfillment_ack_boundary.up.sql",
			sha256: "8c010ba5e23dfc881497965cb73a7d076fb3a1d7c78204585ed6370ba9ffa7a8",
			facts: []string{
				"CREATE FUNCTION fulfillment.create_paid_hold_v1()",
				"CREATE TRIGGER trg_invoice_create_fulfillment_hold",
				"EXECUTE FUNCTION fulfillment.create_paid_hold_v1();",
			},
		},
	} {
		path := filepath.Join(root, "migrations", migration.path)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		if got := hex.EncodeToString(digest[:]); got != migration.sha256 {
			t.Fatalf("released migration %s drifted: got %s", migration.path, got)
		}
		for _, fact := range migration.facts {
			if !strings.Contains(string(raw), fact) {
				t.Fatalf("released migration %s lost cutover object %q", migration.path, fact)
			}
		}
	}

	assertApprovedAuthorityMigrationSetV1(t, root)

	needle := "apply_or_resolve_v28_exact_paid_v1"
	approvedCaller := filepath.Join(root, "internal", "finalityanchorwitnessworkflowauthorityexactpaidpgv1", "store.go")
	candidateSource := filepath.Join(root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_facade_v1.sql")
	approvedMigration := filepath.Join(root, "migrations", "000057_v28_exact_paid_runtime_cutover.up.sql")
	approvedRuntimeCapability := filepath.Join(root, "internal", "finalityanchorwitnesscoordinatorpgv1", "runtime_capability.go")
	approvedMigrationPreflight := filepath.Join(root, "internal", "platform", "migration", "schema57_postgres_preflight.go")
	approvedSourceDirectory := filepath.Join(root, "internal", "finalityauthoritysql")
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(strings.ToLower(string(raw)), needle) &&
				filepath.Clean(path) != filepath.Clean(approvedCaller) &&
				filepath.Clean(path) != filepath.Clean(candidateSource) &&
				filepath.Clean(path) != filepath.Clean(approvedMigration) &&
				filepath.Clean(path) != filepath.Clean(approvedRuntimeCapability) &&
				filepath.Clean(path) != filepath.Clean(approvedMigrationPreflight) &&
				filepath.Clean(filepath.Dir(path)) != filepath.Clean(approvedSourceDirectory) {
				t.Fatalf("unapproved exact-paid SQL source or production consumer exists: %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
