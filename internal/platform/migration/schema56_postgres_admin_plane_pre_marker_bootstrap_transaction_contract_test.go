package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlanePreMarkerBootstrapTransactionSurfaceAndOrder(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{
		"context": false, "errors": false, "fmt": false, "sync": false, "sync/atomic": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected pre-marker bootstrap import %q", value)
		}
		expectedImports[value] = true
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing pre-marker bootstrap import %q", value)
		}
	}
	expectedFunctions := map[string]bool{
		"newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate": false,
		"apply": false,
		"schema56PostgresAdminPlaneValidatePreMarkerBootstrapTransition": false,
		"newSchema56PostgresAdminPlanePreMarkerBootstrapCallbackGate":    false,
		"invoke":         false,
		"closeAndWait":   false,
		"snapshotLocked": false,
		"exact":          false,
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported pre-marker bootstrap function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected pre-marker bootstrap function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				if _, ok := node.(*ast.GoStmt); ok {
					t.Fatalf("pre-marker bootstrap function %s gained a goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported pre-marker bootstrap type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported pre-marker bootstrap value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing pre-marker bootstrap function %q", value)
		}
	}

	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	invoke := schema56PostgresAdminPlaneFindFunction(t, parsed, "invoke")
	invokeBody := source[set.Position(invoke.Body.Pos()).Offset:set.Position(invoke.Body.End()).Offset]
	assertSchema56PreMarkerBootstrapOrder(t, string(invokeBody), []string{
		"validateSessionAndClean55", "lockCompleteSchema55", "auditCompleteSchema55",
		"schema56PostgresAdminPlaneNewCrashRecord", "classifyBootstrapPersistence",
		"stageExactBootstrapAndStopped55", "verifyExactBootstrapAndStopped55",
	})
	apply := schema56PostgresAdminPlaneFindFunction(t, parsed, "apply")
	applyBody := source[set.Position(apply.Body.Pos()).Offset:set.Position(apply.Body.End()).Offset]
	assertSchema56PreMarkerBootstrapOrder(t, string(applyBody), []string{
		"CompareAndSwap", "withAtomicPreMarkerBootstrap", "closeAndWait",
		"schema56PostgresAdminPlanePreMarkerBootstrapResolving", "resolveFreshPreMarkerBootstrap",
		"schema56PostgresAdminPlanePreMarkerBootstrapExactStopped55",
	})
	constructor := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate",
	)
	constructorBody := source[set.Position(constructor.Body.Pos()).Offset:set.Position(constructor.Body.End()).Offset]
	if strings.Count(string(constructorBody), "schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming") != 1 {
		t.Fatal("pre-marker bootstrap constructor is not bound to the unapproved timing gate")
	}

	text := string(source)
	for _, exact := range []string{
		"schema56 PostgreSQL admin-plane pre-marker bootstrap is unresolved",
		"withAtomicPreMarkerBootstrap",
		"resolveFreshPreMarkerBootstrap",
		"validateSessionAndClean55",
		"lockCompleteSchema55",
		"auditCompleteSchema55",
		"classifyBootstrapPersistence",
		"stageExactBootstrapAndStopped55",
		"verifyExactBootstrapAndStopped55",
	} {
		if strings.Count(text, exact) < 1 {
			t.Fatalf("missing pre-marker bootstrap contract %q", exact)
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "stdlib.OpenDB", "os.Getenv", "os.ReadFile",
		"exec.Command", "CREATE TABLE", "CREATE SCHEMA", "INSERT INTO", "DELETE FROM",
		"TRUNCATE", "SetVersion(", "Force(", "ALLOW_CONNECTIONS true", "LOGIN", "GRANT",
		"compiledCandidateTargetDescriptors", "applyResolvedPhase", "resolveFresh(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("pre-marker bootstrap core contains production authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || RepairCandidateSchemaVersion != 55 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/repair target/compiled 56 = %d/%d/%v", ReleaseSchemaMax, RepairCandidateSchemaVersion, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlanePreMarkerBootstrapHasOnlyReviewedProductionAdapter(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	coordinator := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go",
	))
	unallocatedAuthorityAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_unallocated_authority_audit.go",
	))
	allocationOwnershipAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_allocation_global_ownership_audit.go",
	))
	competingSplitAuthorityAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_competing_split_authority_audit.go",
	))
	invoiceFundingProjectionAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_invoice_funding_projection_audit.go",
	))
	invoiceHistoryPaidGenerationAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_invoice_history_paid_generation_audit.go",
	))
	paidOutboxEffectAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_paid_outbox_effect_audit.go",
	))
	m29ManualReviewAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_m29_manual_review_audit.go",
	))
	fulfillmentHoldACKAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_fulfillment_hold_ack_audit.go",
	))
	deliveryIrreversibilityAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_delivery_irreversibility_audit.go",
	))
	immutableMatchingWindowAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_immutable_matching_window_audit.go",
	))
	cleanSourceCatalogAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_clean_source_catalog_audit.go",
	))
	v2AuthoritativeTransferAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_v2_authoritative_transfer_audit.go",
	))
	v3AuthorityAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_v3_authority_audit.go",
	))
	businessFingerprint := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_business_fingerprint.go",
	))
	restoreManifestGenerationAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_restore_manifest_generation_audit.go",
	))
	activationRevocationImpactAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_activation_revocation_impact_audit.go",
	))
	recoveryV2AuthorityAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_recovery_v2_authority_audit.go",
	))
	authorityFingerprint := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_authority_fingerprint.go",
	))
	externalCurrentPrimaryBindingAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_external_current_primary_binding_audit.go",
	))
	restoreActivationAudit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_restore_activation_audit.go",
	))
	schema55SQLAdapter := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_schema55_sql_adapter.go",
	))
	postgresAdapter := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go",
	))
	preRoleSchema55Audit := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_role_schema55_audit.go",
	))
	productionCoordinator := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_coordinator.go",
	))
	targetPhaseAuditor := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_target_phase_auditor.go",
	))
	err := filepath.WalkDir(repository, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" || entry.Name() == "tests" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(entry.Name(), "_test.go") ||
			(filepath.Ext(path) != ".go" && filepath.Ext(path) != ".sql") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		cleanPath := filepath.Clean(path)
		if cleanPath == coordinator {
			return nil
		}
		for _, marker := range []string{
			"newSchema56PostgresAdminPlanePreMarkerBootstrapCandidate",
			"schema56PostgresAdminPlanePreMarkerBootstrapDriver",
			"schema56PostgresAdminPlanePreMarkerBootstrapTransaction",
			"withAtomicPreMarkerBootstrap",
			"resolveFreshPreMarkerBootstrap",
		} {
			if strings.Contains(string(data), marker) {
				if cleanPath == postgresAdapter || cleanPath == productionCoordinator {
					continue
				}
				if cleanPath == targetPhaseAuditor &&
					marker == "schema56PostgresAdminPlanePreMarkerBootstrapTransaction" {
					continue
				}
				if cleanPath == preRoleSchema55Audit &&
					marker == "schema56PostgresAdminPlanePreMarkerBootstrapTransaction" {
					continue
				}
				if (cleanPath == unallocatedAuthorityAudit || cleanPath == allocationOwnershipAudit ||
					cleanPath == competingSplitAuthorityAudit || cleanPath == invoiceFundingProjectionAudit ||
					cleanPath == invoiceHistoryPaidGenerationAudit || cleanPath == paidOutboxEffectAudit ||
					cleanPath == m29ManualReviewAudit || cleanPath == fulfillmentHoldACKAudit ||
					cleanPath == deliveryIrreversibilityAudit || cleanPath == immutableMatchingWindowAudit ||
					cleanPath == cleanSourceCatalogAudit || cleanPath == v2AuthoritativeTransferAudit ||
					cleanPath == v3AuthorityAudit || cleanPath == businessFingerprint ||
					cleanPath == restoreManifestGenerationAudit || cleanPath == activationRevocationImpactAudit ||
					cleanPath == recoveryV2AuthorityAudit || cleanPath == authorityFingerprint) &&
					marker == "schema56PostgresAdminPlanePreMarkerBootstrapTransaction" {
					continue
				}
				if (cleanPath == externalCurrentPrimaryBindingAudit || cleanPath == restoreActivationAudit ||
					cleanPath == schema55SQLAdapter) &&
					marker == "schema56PostgresAdminPlanePreMarkerBootstrapTransaction" {
					continue
				}
				t.Fatalf("unexpected pre-marker bootstrap consumer %q in %s", marker, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(repository, "migrations", "000056*"))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
}

func assertSchema56PreMarkerBootstrapOrder(t *testing.T, source string, calls []string) {
	t.Helper()
	previous := -1
	for _, call := range calls {
		position := strings.Index(source, call)
		if position < 0 || position <= previous {
			t.Fatalf("pre-marker bootstrap order %q after %d in %q", call, previous, source)
		}
		previous = position
	}
}
