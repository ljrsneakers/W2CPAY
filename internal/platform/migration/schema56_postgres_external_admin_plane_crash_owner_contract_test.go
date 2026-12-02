package migration

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneCrashOwnerIsPrivateSameRootAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_external_admin_plane_crash_owner.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported crash-owner function %q", value.Name.Name)
			}
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
					t.Fatalf("crash-owner function %s gained retry, loop, or goroutine", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported crash-owner type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported crash-owner value %q", name.Name)
						}
					}
				}
			}
		}
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"sql.Open", "stdlib.OpenDB", "os.Getenv", "exec.Command", "SetVersion(",
		"ALLOW_CONNECTIONS true", "000056", "compiledCandidateTargetDescriptors",
		"LOGIN", "GRANT", "re-admission",
	} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("crash-owner candidate contains forbidden activation %q", forbidden)
		}
	}
	withOwner := schema56PostgresAdminPlaneFindFunction(t, parsed, "withOwner")
	counts := make(map[string]int)
	ast.Inspect(withOwner.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			counts[selector.Sel.Name]++
		}
		return true
	})
	if counts["withExclusiveCrashRecoveryOwner"] != 1 {
		t.Fatalf("external crash-owner acquisition calls = %d", counts["withExclusiveCrashRecoveryOwner"])
	}
	invoke := schema56PostgresAdminPlaneFindFunction(t, parsed, "invoke")
	invokeSource := string(source[set.Position(invoke.Pos()).Offset:set.Position(invoke.End()).Offset])
	if strings.Count(invokeSource, ".recovery.persistStopped55(") != 1 ||
		strings.Count(invokeSource, ".recovery.resolveCurrent(") != 1 {
		t.Fatal("crash-owner callback does not own the two fixed recovery operations")
	}
	for _, method := range []string{"persistStopped55", "resolveCurrent"} {
		declaration := schema56PostgresAdminPlaneFindFunction(t, parsed, method)
		signature := string(source[set.Position(declaration.Type.Pos()).Offset:set.Position(declaration.Type.End()).Offset])
		if strings.Contains(signature, "schema56PostgresAdminPlaneCrashOwner") ||
			strings.Contains(signature, "func(") {
			t.Fatalf("%s accepts caller crash-owner authority: %s", method, signature)
		}
	}
	providerSource, err := os.ReadFile("schema56_postgres_external_admin_plane_provider.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(providerSource), "schema56PostgresExternalAdminPlaneCrashOwnerAuthority") != 1 {
		t.Fatal("single-root provider does not embed the crash-owner authority exactly once")
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresExternalAdminPlaneCrashOwnerHasOnlyReviewedCoordinatorConsumers(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") ||
			filepath.Ext(entry.Name()) != ".go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_crash_owner.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_provider.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_protocol_root_candidate.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_runtime_root_candidate.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_host_root_candidate.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_protocol_controller_root_host_authority_candidate.go" ||
			entry.Name() == "schema56_postgres_admin_plane_pre_marker_coordinator.go" ||
			entry.Name() == "schema56_postgres_admin_plane_post_marker_coordinator.go" ||
			entry.Name() == "schema56_postgres_admin_plane_process_death_sql_action_coordinator.go" ||
			entry.Name() == "schema56_postgres_admin_plane_process_death_recovery.go" {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, marker := range []string{
			"schema56PostgresExternalAdminPlaneCrashOwnerCandidate",
			"newSchema56PostgresExternalAdminPlaneCrashOwnerCandidate",
			"withExclusiveCrashRecoveryOwner",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected crash-owner consumer %q in %s", marker, entry.Name())
			}
		}
	}
}
