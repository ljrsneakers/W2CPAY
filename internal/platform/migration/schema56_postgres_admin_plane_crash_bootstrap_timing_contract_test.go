package migration

import (
	"crypto/sha256"
	"fmt"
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

func TestSchema56PostgresAdminPlaneCrashBootstrapTimingUsesFrozenPlacementApproval(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_crash_bootstrap_timing.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	expectedImports := map[string]bool{"crypto/sha256": false, "errors": false}
	expectedFunctions := map[string]bool{
		"schema56PostgresAdminPlaneCrashBootstrapTimingRequirements":       false,
		"schema56PostgresAdminPlaneCrashBootstrapTimingRefusals":           false,
		"schema56PostgresAdminPlaneCrashBootstrapTimingRequirementsSHA256": false,
		"schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming":    false,
	}
	for _, item := range parsed.Imports {
		value, unquoteErr := strconv.Unquote(item.Path.Value)
		if unquoteErr != nil {
			t.Fatal(unquoteErr)
		}
		if _, ok := expectedImports[value]; !ok {
			t.Fatalf("unexpected bootstrap-timing import %q", value)
		}
		expectedImports[value] = true
	}
	for value, seen := range expectedImports {
		if !seen {
			t.Fatalf("missing bootstrap-timing import %q", value)
		}
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported bootstrap-timing function %q", value.Name.Name)
			}
			if _, ok := expectedFunctions[value.Name.Name]; !ok {
				t.Fatalf("unexpected bootstrap-timing function %q", value.Name.Name)
			}
			expectedFunctions[value.Name.Name] = true
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("bootstrap-timing function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneCrashBootstrapTimingRequirementsSHA256" {
						t.Fatalf("bootstrap-timing function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					t.Fatalf("bootstrap timing gained an approvable type %q", item.Name.Name)
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported bootstrap-timing value %q", name.Name)
						}
					}
				}
			}
		}
	}
	for value, seen := range expectedFunctions {
		if !seen {
			t.Fatalf("missing bootstrap-timing function %q", value)
		}
	}
	if err := schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming(); err != nil {
		t.Fatalf("frozen bootstrap timing refused: %v", err)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, approval := range []string{
		"schema56PostgresAdminPlaneRequireApprovedCrashPersistencePlacement",
		"schema56PostgresAdminPlaneRequireApprovedPreMarkerBootstrapSQLSource",
	} {
		if strings.Count(text, approval) != 1 {
			t.Fatalf("bootstrap timing approval count %q = %d", approval, strings.Count(text, approval))
		}
	}
	for _, exact := range []string{
		"w2cpay/schema56/admin-plane/crash-bootstrap-timing-requirements/v1",
		"exact-clean55-base-and-unchanged-repair-bytes",
		"pre-marker-transactional-ddl-and-stopped55-insert-one-c1-commit",
		"clean55-marker-unchanged-through-bootstrap-resolution",
		"target-migration-remains-separate-and-stopped-safe",
		"rewrite-rename-or-append-existing-000055-bytes",
		"create-stopped55-relation-inside-000056-after-dirty-marker",
		"mechanical-000056-bootstrap-then-target57-recurses-stopped-receipt",
		"ordinary-migration-mode-bypass-without-pre-marker-proof",
		"raw-marker-set-version-force-or-dirty-state-repair",
		"unreviewed-version-renumbering-or-target-semantic-drift",
	} {
		if strings.Count(text, exact) != 1 {
			t.Fatalf("bootstrap-timing contract count %q = %d", exact, strings.Count(text, exact))
		}
	}
	for _, forbidden := range []string{
		"database/sql", "pgx", "net/http", "sql.Open", "stdlib.OpenDB", "os.Getenv",
		"os.ReadFile", "exec.Command", "CREATE TABLE", "CREATE SCHEMA", "SetVersion(",
		"Force(", "ALLOW_CONNECTIONS true", "LOGIN", "GRANT", "compiledCandidateTargetDescriptors",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("bootstrap-timing contract contains implementation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || RepairCandidateSchemaVersion != 55 || IsCompiledCandidateTarget(56) {
		t.Fatalf(
			"release max/repair target/compiled 56 = %d/%d/%v",
			ReleaseSchemaMax,
			RepairCandidateSchemaVersion,
			IsCompiledCandidateTarget(56),
		)
	}
	descriptors := compiledCandidateTargetDescriptors()
	if len(descriptors) != 1 {
		t.Fatalf("compiled candidate descriptor count = %d", len(descriptors))
	}
	descriptor, ok := descriptors[55]
	if !ok || descriptor.Target != 55 || descriptor.RequiredBase != 54 ||
		descriptor.Mode != candidateTargetRepair || descriptor.Factory != nil {
		t.Fatalf("compiled candidate descriptor = %#v/%v", descriptor, ok)
	}
}

func TestSchema56PostgresAdminPlaneCrashBootstrapTimingHasNoActivationOrRenumbering(t *testing.T) {
	t.Parallel()
	repository := filepath.Clean(filepath.Join("..", "..", ".."))
	timingDefinition := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_crash_bootstrap_timing.go",
	))
	coordinator := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_bootstrap_transaction.go",
	))
	postgresAdapter := filepath.Clean(filepath.Join(
		repository,
		"internal", "platform", "migration", "schema56_postgres_admin_plane_pre_marker_bootstrap_postgres.go",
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
		if strings.Contains(string(data), "w2cpay/schema56/admin-plane/crash-bootstrap-timing-requirements/v1") &&
			cleanPath != timingDefinition {
			t.Fatalf("unexpected bootstrap-timing domain consumer in %s", path)
		}
		if strings.Contains(string(data), "schema56PostgresAdminPlaneRequireApprovedCrashBootstrapTiming") &&
			cleanPath != timingDefinition && cleanPath != coordinator && cleanPath != postgresAdapter {
			t.Fatalf("unexpected bootstrap-timing approval consumer in %s", path)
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
	for path, expected := range map[string]string{
		filepath.Join(repository, "migrations", "000055_v28_outbox_binding_repair.up.sql"):   "c069e83fa24451b92b637a434537817aae4cf80e46e061d926d41699a8ffa772",
		filepath.Join(repository, "migrations", "000055_v28_outbox_binding_repair.down.sql"): "8e042655c6bdd1750e46e6f288d9a74c6d0fec11e810fc0d84e973394efc6a2f",
	} {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		actual := fmt.Sprintf("%x", sha256.Sum256(data))
		if actual != expected {
			t.Fatalf("reviewed migration digest %s = %s, want %s", path, actual, expected)
		}
	}
}
