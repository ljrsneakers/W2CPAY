package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const exactPaidCandidateChainClosureA47V1 = "A47_TEST_ONLY_A34_A46_WORKFLOW_CALL_CHAIN_CLOSED_PRODUCTION_UNASSIGNED_V1"

var errExactPaidCandidateChainClosureA47V1 = errors.New("exact-paid A47 candidate chain closure invariant")

type exactPaidCandidateIdentityA47V1 struct {
	file     string
	identity string
}

func exactPaidCandidateChainIdentitiesA47V1() []exactPaidCandidateIdentityA47V1 {
	return []exactPaidCandidateIdentityA47V1{
		{file: "exact_paid_complete_and_apply_receipt_bridge_candidate_a34_test.go", identity: "A34_TEST_ONLY_SINGLE_COMPLETE_AND_APPLY_SEALED_RECEIPT_VARIANT_V1"},
		{file: "exact_paid_owner_derived_mechanics_candidate_a35_test.go", identity: "A35_TEST_ONLY_EFFECT_SCOPED_CODE_OWNED_GENERIC_MECHANICS_V1"},
		{file: "exact_paid_owner_provisioner_derived_mechanics_candidate_a36_test.go", identity: "A36_TEST_ONLY_A35_DERIVED_MECHANICS_OWNER_PROVISIONER_BINDING_V1"},
		{file: "exact_paid_owner_source_row_loader_projection_candidate_a37_test.go", identity: "A37_TEST_ONLY_A2_RAW_A35_DERIVED_OWNER_SOURCE_PROJECTION_V1"},
		{file: "exact_paid_sql_facade_result_bridge_candidate_a38_test.go", identity: "A38_TEST_ONLY_LITERAL_FACADE_ROW_ABI_TO_A34_SEALED_EXACT_RESULT_V1"},
		{file: "exact_paid_sql_facade_transaction_finalizer_candidate_a39_test.go", identity: "A39_TEST_ONLY_A38_EXPLICIT_TRANSACTION_FINALIZATION_V1"},
		{file: "exact_paid_sql_facade_invocation_resolution_candidate_a40_test.go", identity: "A40_TEST_ONLY_A39_DISTINCT_INVOCATION_EXACT_REPLAY_RESOLUTION_V1"},
		{file: "exact_paid_sql_facade_process_invocation_identity_candidate_a41_test.go", identity: "A41_TEST_ONLY_CRYPTOGRAPHIC_PROCESS_OWNED_INVOCATION_IDENTITIES_V1"},
		{file: "exact_paid_complete_and_apply_invocation_bridge_candidate_a42_test.go", identity: "A42_TEST_ONLY_A40_FINALIZED_INVOCATION_TO_SINGLE_A34_OUTCOME_V1"},
		{file: "exact_paid_sql_facade_single_invocation_driver_candidate_a43_test.go", identity: "A43_TEST_ONLY_A39_A41_A42_ONE_FACADE_TRANSACTION_DRIVER_V1"},
		{file: "exact_paid_sql_facade_explicit_resolution_driver_candidate_a44_test.go", identity: "A44_TEST_ONLY_A43_UNKNOWN_A39_A41_A42_EXPLICIT_ONE_REPLAY_TRANSACTION_V1"},
		{file: "exact_paid_sql_facade_unknown_convergence_driver_candidate_a45_test.go", identity: "A45_TEST_ONLY_A43_UNKNOWN_ONE_A39_TRANSACTION_FRESH_REPLAY_OR_NEW_UNKNOWN_HEAD_V1"},
		{file: "exact_paid_sql_facade_lifecycle_driver_candidate_a46_test.go", identity: "A46_TEST_ONLY_A43_INITIAL_A45_CONVERGENCE_SINGLE_OPAQUE_CONTINUATION_SURFACE_V1"},
	}
}

func TestExactPaidCandidateChainClosureA47FreezesA34ThroughA46IdentitiesV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	packageDirectory := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2")
	for _, candidate := range exactPaidCandidateChainIdentitiesA47V1() {
		raw, err := os.ReadFile(filepath.Join(packageDirectory, candidate.file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(raw), candidate.identity) != 1 {
			t.Fatalf("candidate identity absent or duplicated: file=%s identity=%s", candidate.file, candidate.identity)
		}
	}

	a46Path := filepath.Join(packageDirectory, "exact_paid_sql_facade_lifecycle_driver_candidate_a46_test.go")
	a46Source := exactPaidFunctionSourceCandidateA18V1(t, a46Path, "executeExactPaidSQLFacadeLifecycleCandidateA46V1")
	if strings.Count(a46Source, "executeExactPaidSQLFacadeSingleInvocationCandidateA43V1") != 1 ||
		strings.Count(a46Source, "continueExactPaidSQLFacadeUnknownCandidateA45V1") != 1 {
		t.Fatal("A46 no longer owns exactly one initial and one opaque-continuation branch")
	}
	for _, forbidden := range []string{
		"resolveExactPaidSQLFacadeExplicitInvocationCandidateA44V1", "runExactPaidSQLFacadeTransactionCandidateA39V1",
		"for {", "go func(", "time.Sleep", "CompleteAndApplyExactPaid",
	} {
		if strings.Contains(a46Source, forbidden) {
			t.Fatalf("final A46 lifecycle surface acquired superseded, nested, retry, or alternate authority %q", forbidden)
		}
	}
}

func TestExactPaidCandidateChainClosureA47ManifestAndRunnerStayExplicitV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	documentPath := filepath.Join(root, "docs", "security", "h1-finality-authority-v28-exact-paid-candidate-chain-closure-20260825.md")
	document, err := os.ReadFile(documentPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"Status: **A34-A46 candidate workflow call chain closed; production authority unassigned**",
		"EXACT_PAID_CANDIDATE_CHAIN_CLOSURE=" + exactPaidCandidateChainClosureA47V1,
		"EXACT_PAID_FINAL_LIFECYCLE_DRIVER=" + exactPaidSQLFacadeLifecycleDriverCandidateA46V1,
		"EXACT_PAID_A44_STATUS=SUPERSEDED_BY_A45_A46",
		"EXACT_PAID_SQL_SOURCE=UNASSIGNED",
		"MIGRATION_SOURCE_APPROVAL=UNASSIGNED",
		"RUNTIME_ROLE_IDENTITIES=UNASSIGNED",
		"COORDINATOR_EXECUTABLE=UNASSIGNED",
		"H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT",
		"H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT",
		"H1_STATUS=OPEN",
		"RELEASE_SCHEMA_MAX=54",
	} {
		if strings.Count(string(document), required) != 1 {
			t.Fatalf("A47 closure manifest field absent or duplicated: %s", required)
		}
	}

	runnerPath := filepath.Join(root, "tests", "candidates", "finality_authority_exact_paid_complete_money_prefix_pg_a19", "run.ps1")
	runner, err := os.ReadFile(runnerPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"FINALITY_AUTHORITY_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE_A47_OK\\|1",
		"H1_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE=" + exactPaidCandidateChainClosureA47V1,
		"H1_SQL_FACADE_EXPLICIT_RESOLUTION_DRIVER_A44=SUPERSEDED_BY_A45_A46",
		"H1_CANDIDATE_WORKFLOW_CALL_CHAIN_STATUS=CLOSED",
		"H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT",
		"H1_STATUS=OPEN",
		"SCHEMA_MAX=54",
	} {
		if !strings.Contains(string(runner), required) {
			t.Fatalf("A47 runner closure field missing: %s", required)
		}
	}
}

func TestExactPaidCandidateChainClosureA47RemainsTestOnlyAndNonactivatingV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	migrationSource, err := os.ReadFile(filepath.Join(root, "internal", "platform", "migration", "migration.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrationSource), "ReleaseSchemaMax uint = 54") {
		t.Fatal("A47 closure changed the release schema ceiling")
	}
	assertApprovedAuthorityMigrationSetV1(t, root)
	if !errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) ||
		!errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("A47 closure assigned a production approval")
	}
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(raw), exactPaidCandidateChainClosureA47V1) ||
				strings.Contains(string(raw), "executeExactPaidSQLFacadeLifecycleCandidateA46V1") {
				t.Fatalf("test-only A47/A46 closure acquired a production consumer: %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_CANDIDATE_CHAIN_CLOSURE_A47_OK|1")
}

func TestExactPaidCandidateChainClosureA47IdentityIsStableV1(t *testing.T) {
	if exactPaidCandidateChainClosureA47V1 != "A47_TEST_ONLY_A34_A46_WORKFLOW_CALL_CHAIN_CLOSED_PRODUCTION_UNASSIGNED_V1" ||
		errExactPaidCandidateChainClosureA47V1.Error() != "exact-paid A47 candidate chain closure invariant" {
		t.Fatal("A47 closure identity drifted")
	}
}
