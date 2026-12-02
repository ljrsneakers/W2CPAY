package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashPersistencePlacementUsesFrozenSourceApproval(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_crash_persistence_placement.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{"crypto/sha256": false, "errors": false}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneCrashPersistenceRequirements":             false,
		"schema56PostgresAdminPlaneCrashPersistenceRefusals":                 false,
		"schema56PostgresAdminPlaneCrashPersistenceRequirementsSHA256":       false,
		"schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement": false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected persistence-placement import %q", value)
		}
		expectedImports[value] = true
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing persistence-placement import %q", value)
		}
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported persistence-placement function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected persistence-placement function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("persistence-placement function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneCrashPersistenceRequirementsSHA256" {
						t.Fatalf("persistence-placement function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					t.Fatalf("persistence placement gained an approvable type %q", item.Name.Name)
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported persistence-placement value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing persistence-placement function %q", value)
		}
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement(); err != nil {
		t.Fatalf("frozen placement refused: %v", err)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if strings.Count(text, "schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource") != 1 {
		t.Fatal("placement approval is not bound exactly once to the frozen SQL source")
	}
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/crash-persistence-requirements/v1",
		"stopped55-committed-while-marker-clean55-before-any-dirty56-write",
		"same-c1-business-transaction-and-complete-schema55-snapshot",
		"fresh-current-primary-transaction-resolves-every-commit-outcome",
		"persistent-wal-backed-crash-and-restart-readable",
		"synchronous-commit-and-no-transport-result-authority",
		"exact-crash-record-and-monotone-chain-codec",
		"one-to-three-record-cardinality-and-append-only-transitions",
		"same-external-root-owner-generation-and-monotone-epoch",
		"reviewed-owner-acl-rls-and-no-runtime-direct-table-authority",
		"backup-pitr-restore-and-failover-ownership-contract",
		"reviewed-pre-dirty-creation-and-upgrade-provenance",
		"fresh-live-admission-authorization-drain-catalog-business-join",
		"exact-selector-manifest-stopped-receipt-and-control-identity-binding",
		"no-caller-environment-file-clock-or-digest-selected-authority",
		"separate-reviewed-re-admission-never-implied-by-clean56",
		"created-by-000056-after-stopped55-is-required",
		"modified-existing-000055-or-older-migration",
		"ad-hoc-preflight-or-stop-callback-ddl",
		"temporary-or-unlogged-relation",
		"schema-migrations-or-unrelated-audit-relation",
		"runner-only-shadow-or-copy-table",
		"caller-environment-file-or-raw-sql-selected-location",
		"database-local-row-sequence-or-advisory-lock-owner",
		"unspecified-external-store-or-driver",
		"second-truth-source-without-restore-and-failover-ownership",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("persistence-placement contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "sql.Open", "stdlib.OpenDB", "os.Getenv", "os.ReadFile",
		"exec.Command", "CREATE TABLE", "CREATE SCHEMA", "TEMP TABLE", "UNLOGGED",
		"SetVersion(", "ALLOW_CONNECTIONS true", "LOGIN", "GRANT", "compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("persistence-placement contract contains authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlaneCrashPersistenceHasOneReviewedPreMarkerConsumer(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(entry.Name()) != ".go" {
			continue
		}
		set := token.NewFileSet()
		parsed, parseErr := parser.ParseFile(set, entry.Name(), nil, parser.AllErrors)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && (function.Name.Name == "applyResolvedPhase" || function.Name.Name == "resolveFresh") &&
				entry.Name() != "schema56_postgres_admin_plane_crash_phase_postgres_store.go" {
				t.Fatalf("concrete crash Store method %q in %s", function.Name.Name, entry.Name())
			}
		}
		if entry.Name() == "schema56_postgres_admin_plane_crash_persistence_placement.go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_bootstrap_timing.go" ||
			entry.Name() == "schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_phase_postgres_store.go" {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, marker := range []string{
			"schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement",
			"w2cpay/schema56/admin-plane/crash-persistence-requirements/v1",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected persistence-placement consumer %q in %s", marker, entry.Name())
			}
		}
	}
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	matches, err := filepath.Glob(filepath.Join(repository, "migrations", "000056*"))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
	migrationFiles, err := filepath.Glob(filepath.Join(repository, "migrations", "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, migrationPath := range migrationFiles {
		data, readErr := os.ReadFile(migrationPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, marker := range []string{
			"stopped55", "admin_plane_crash", "crash-record-codec", "crash-chain-codec",
		} {
			if strings.Contains(strings.ToLower(string(data)), marker) {
				t.Fatalf("migration %s gained crash persistence marker %q", migrationPath, marker)
			}
		}
	}
}
