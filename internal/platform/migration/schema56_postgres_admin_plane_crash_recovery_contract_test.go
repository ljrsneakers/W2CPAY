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

func TestSchema56PostgresAdminPlaneCrashRecoveryIsPrivateMonotoneAndUnregistered(t *testing.T) {
	t.Parallel()
	path := "schema56_postgres_admin_plane_crash_recovery.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported crash-recovery function %q", value.Name.Name)
			}
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.GoStmt:
					t.Fatalf("crash-recovery function %s gained retry or goroutine", value.Name.Name)
				case *ast.RangeStmt:
					if value.Name.Name != "schema56PostgresAdminPlaneValidateCrashChain" {
						t.Fatalf("crash-recovery function %s gained a range loop", value.Name.Name)
					}
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported crash-recovery type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported crash-recovery value %q", name.Name)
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
	} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("crash-recovery candidate contains forbidden activation %q", forbidden)
		}
	}
	persist := schema56PostgresAdminPlaneFindFunction(t, parsed, "persistTransition")
	positions := make(map[string][]token.Pos)
	ast.Inspect(persist.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			positions[selector.Sel.Name] = append(positions[selector.Sel.Name], call.Pos())
		}
		return true
	})
	apply := positions["applyResolvedPhase"]
	resolve := positions["resolveTransition"]
	if len(apply) != 1 || len(resolve) != 1 || apply[0] >= resolve[0] {
		t.Fatalf("apply/resolve order = %v/%v", apply, resolve)
	}
	stopped := schema56PostgresAdminPlaneFindFunction(t, parsed, "stoppedTransition")
	stoppedSource := string(source[set.Position(stopped.Pos()).Offset:set.Position(stopped.End()).Offset])
	if strings.Count(stoppedSource, "schema56PostgresAdminPlaneDurableStopped55") != 1 ||
		strings.Contains(stoppedSource, "schema56PostgresAdminPlaneDurableDirty56") ||
		strings.Contains(stoppedSource, "schema56PostgresAdminPlaneDurableClean56") {
		t.Fatal("stopped transition is not fixed to stopped55")
	}
	if strings.Count(string(source), ".applyResolvedPhase(") != 1 {
		t.Fatal("crash-recovery candidate gained an alternate durable write path")
	}
	for _, method := range []string{"persistDirty56", "persistClean56", "nextTransition"} {
		if schema56PostgresAdminPlaneFindFunction(t, parsed, method) == nil {
			t.Fatalf("missing monotone phase method %q", method)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func TestSchema56PostgresAdminPlaneCrashRecoveryHasOnlyReviewedProductionConsumers(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(entry.Name()) != ".go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_recovery.go" ||
			entry.Name() == "schema56_postgres_external_admin_plane_crash_owner.go" ||
			entry.Name() == "schema56_postgres_admin_plane_crash_phase_postgres_store.go" ||
			entry.Name() == "schema56_postgres_admin_plane_post_marker_coordinator.go" {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, marker := range []string{
			"schema56PostgresAdminPlaneCrashRecoveryCandidate",
			"newSchema56PostgresAdminPlaneCrashRecoveryCandidate",
			"schema56PostgresAdminPlaneCrashStore",
		} {
			if strings.Contains(string(data), marker) {
				t.Fatalf("unexpected crash-recovery consumer %q in %s", marker, entry.Name())
			}
		}
	}
}
