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

func TestSchema56PostgresAdminPlaneCrashExternalStoreAtomicityStaysUnapproved(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_crash_external_store_atomicity.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{"crypto/sha256": false, "errors": false}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirements":       false,
		"schema56PostgresAdminPlaneCrashExternalStoreAtomicityRefusals":           false,
		"schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirementsSHA256": false,
		"schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity":    false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected external-store atomicity import %q", value)
		}
		expectedImports[value] = true
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing external-store atomicity import %q", value)
		}
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported external-store atomicity function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected external-store atomicity function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("external-store atomicity function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneCrashExternalStoreAtomicityRequirementsSHA256" {
						t.Fatalf("external-store atomicity function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					t.Fatalf("external-store atomicity gained an approvable type %q", item.Name.Name)
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported external-store atomicity value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing external-store atomicity function %q", value)
		}
	}
	approval := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity",
	)
	if len(approval.Body.List) != 1 {
		t.Fatalf("external-store approval statement count = %d", len(approval.Body.List))
	}
	result, ok := approval.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(result.Results) != 1 {
		t.Fatal("external-store approval is not one unconditional error return")
	}
	identifier, ok := result.Results[0].(*ast.Ident)
	if !ok || identifier.Name != "errSchema56PostgresAdminPlaneCrashExternalStoreAtomicity" {
		t.Fatalf("external-store approval return = %#v", result.Results[0])
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/crash-external-store-atomicity-requirements/v1",
		"one-atomic-decision-covering-c1-and-external-durability",
		"exact-both-neither-pg-only-external-only-classification",
		"mixed-state-is-unresolved-and-never-compensated-or-promoted",
		"c1-commit-before-external-prepare-crash-yields-pg-only",
		"c1-commit-before-external-commit-crash-yields-pg-only",
		"external-commit-before-c1-prepare-crash-yields-external-only",
		"external-commit-before-c1-commit-crash-yields-external-only",
		"parallel-c1-success-external-failure-yields-pg-only",
		"parallel-external-success-c1-failure-yields-external-only",
		"delete-rollback-retry-or-promotion-compensation-is-forbidden",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("external-store atomicity count %q = %d", exact, strings.Count(text, exact))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "net/rpc", "sql.Open", "stdlib.OpenDB",
		"os.Getenv", "os.ReadFile", "exec.Command", "PREPARE TRANSACTION", "COMMIT PREPARED",
		"ROLLBACK PREPARED", "CREATE TABLE", "SetVersion(", "ALLOW_CONNECTIONS true",
		"LOGIN", "GRANT", "compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("external-store atomicity contract contains implementation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlaneCrashExternalStoreHasNoDriverOrStoreImplementation(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	allowed := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_crash_external_store_atomicity.go",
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
		if filepath.Clean(path) != allowed {
			for _, marker := range []string{
				"schema56PostgresAdminPlaneRequireApprovedCrashExternalStoreAtomicity",
				"w2cpay/schema56/admin-plane/crash-external-store-atomicity-requirements/v1",
			} {
				if strings.Contains(string(data), marker) {
					t.Fatalf("unexpected external-store atomicity consumer %q in %s", marker, path)
				}
			}
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		set := token.NewFileSet()
		parsed, parseErr := parser.ParseFile(set, path, data, parser.AllErrors)
		if parseErr != nil {
			return parseErr
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && (function.Name.Name == "applyResolvedPhase" || function.Name.Name == "resolveFresh") &&
				filepath.Base(path) != "schema56_postgres_admin_plane_crash_phase_postgres_store.go" {
				t.Fatalf("concrete crash Store method %q in %s", function.Name.Name, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
