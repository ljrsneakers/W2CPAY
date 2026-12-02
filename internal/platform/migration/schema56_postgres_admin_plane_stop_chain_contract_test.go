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

func TestSchema56PostgresAdminPlaneStopChainProductionShape(t *testing.T) {
	t.Parallel()

	path := filepath.Join("schema56_postgres_admin_plane_stop_chain.go")
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported stop-chain function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported stop-chain type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported stop-chain value %q", name.Name)
						}
					}
				}
			}
		}
	}

	run := schema56PostgresAdminPlaneFindFunction(t, parsed, "run")
	want := []string{
		"schema56DatabaseConnectionFenceApply",
		"schema56PostgresClusterAdmissionFenceApply",
		"schema56PostgresClusterBackendDrainApply",
		"classify",
		"schema56PostgresRoleACLFenceApply",
	}
	positions := make(map[string][]token.Pos)
	ast.Inspect(run.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		identifier, ok := call.Fun.(*ast.Ident)
		if ok {
			positions[identifier.Name] = append(positions[identifier.Name], call.Pos())
		} else if selector, selectorOK := call.Fun.(*ast.SelectorExpr); selectorOK {
			positions[selector.Sel.Name] = append(positions[selector.Sel.Name], call.Pos())
		}
		return true
	})
	previous := token.NoPos
	for _, name := range want {
		if len(positions[name]) != 1 {
			t.Fatalf("%s calls = %d, want 1", name, len(positions[name]))
		}
		if previous.IsValid() && positions[name][0] <= previous {
			t.Fatalf("fixed stop-chain order drifted at %s", name)
		}
		previous = positions[name][0]
	}
	if len(positions["schema56PostgresTargetBackendDrainApply"]) != 0 {
		t.Fatal("stop chain downgraded to target-only backend drain")
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"schema56PostgresAdminPlaneRoleACLPlan",
		"rolePlan",
		"classifier *schema56PostgresAdminPlaneAuthorityClassifierCandidate",
		"connectionExecutor",
		"connectionResolverA",
		"connectionResolverB",
		"clusterExecutor",
		"clusterResolverA",
		"clusterResolverK",
		"clusterDrainExecutor",
		"roleExecutor",
		"roleResolverA",
		"roleResolverB",
	} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("caller authority seam remains: %s", forbidden)
		}
	}
	constructor := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "newSchema56PostgresAdminPlaneStopChainCandidate",
	)
	constructorSource := string(source[set.Position(constructor.Pos()).Offset:set.Position(constructor.End()).Offset])
	for _, required := range []string{
		"dependencies schema56PostgresAdminPlaneStopChainDependencies",
		"provider *schema56PostgresExternalAdminPlaneProviderCandidate",
		"newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(dependencies.controlPlane)",
		"newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(pinnedExecutor)",
		"stageSource:  schema56PostgresAdminPlaneStopChainPostgresStageSourceCandidate{}",
	} {
		if strings.Count(constructorSource, required) != 1 {
			t.Fatalf("fixed classifier composition %q count=%d", required, strings.Count(constructorSource, required))
		}
	}
	for required, count := range map[string]int{
		"newSchema56DatabaseConnectionFencePostgresDependenciesCandidate(":       1,
		"newSchema56PostgresClusterAdmissionFencePostgresDependenciesCandidate(": 1,
		"newSchema56PostgresClusterBackendDrainPostgresDependenciesCandidate(":   1,
		"newSchema56PostgresRoleACLFencePostgresDependenciesCandidate(":          1,
	} {
		if strings.Count(string(source), required) != count {
			t.Fatalf("fixed PostgreSQL stage composer %q count=%d, want %d", required, strings.Count(string(source), required), count)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneEntryHasNoCallerChangeClosure(t *testing.T) {
	t.Parallel()

	set := token.NewFileSet()
	parsed, err := parser.ParseFile(
		set,
		"schema56_postgres_external_admin_plane_lease.go",
		nil,
		parser.AllErrors,
	)
	if err != nil {
		t.Fatal(err)
	}
	entry := schema56PostgresAdminPlaneFindFunction(
		t,
		parsed,
		"changeToStoppedWithExternalProvider",
	)
	for _, field := range entry.Type.Params.List {
		foundFunction := false
		ast.Inspect(field.Type, func(node ast.Node) bool {
			if _, ok := node.(*ast.FuncType); ok {
				foundFunction = true
			}
			return true
		})
		if foundFunction {
			t.Fatal("external admin-plane entry accepts a caller function")
		}
	}
	source, err := os.ReadFile("schema56_postgres_admin_plane_serialization.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(source), "schema56PostgresTargetBackendDrainReceipt") {
		t.Fatal("admin-plane stopped evidence still accepts target-only drain")
	}
}

func TestSchema56PostgresExternalAdminPlaneProviderIsPrivateSingleRootAndOneShot(t *testing.T) {
	t.Parallel()

	path := "schema56_postgres_external_admin_plane_provider.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported provider function %q", value.Name.Name)
			}
			ast.Inspect(value.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
					t.Fatalf("provider function %s gained retry or concurrency", value.Name.Name)
				}
				return true
			})
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported provider type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported provider value %q", name.Name)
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
	constructor := schema56PostgresAdminPlaneFindFunction(
		t, parsed, "newSchema56PostgresExternalAdminPlaneProviderCandidate",
	)
	constructorSource := string(source[set.Position(constructor.Pos()).Offset:set.Position(constructor.End()).Offset])
	for required, count := range map[string]int{
		"root schema56PostgresExternalAdminPlaneRoot":                         1,
		"newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate": 1,
		"newSchema56PostgresAdminPlaneSerializationCandidate":                 1,
		"newSchema56PostgresAdminPlaneStopChainCandidate":                     1,
	} {
		if strings.Count(constructorSource, required) != count {
			t.Fatalf("provider constructor %q count=%d, want %d", required, strings.Count(constructorSource, required), count)
		}
	}
	if strings.Count(constructorSource, "root,\n\t\troot,") != 1 {
		t.Fatal("credential/HBA executor is not bound to the same root twice")
	}
	change := schema56PostgresAdminPlaneFindFunction(t, parsed, "changeToStopped")
	changeSource := string(source[set.Position(change.Pos()).Offset:set.Position(change.End()).Offset])
	for required, count := range map[string]int{
		"CompareAndSwap(0, 1)":                               1,
		"changeToStoppedWithExternalProvider(ctx, provider)": 1,
	} {
		if strings.Count(changeSource, required) != count {
			t.Fatalf("provider one-shot shape %q count=%d, want %d", required, strings.Count(changeSource, required), count)
		}
	}
	for _, forbidden := range []string{"sql.Open", "stdlib.OpenDB", "os.Getenv", "exec.Command"} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("provider contains forbidden capability %q", forbidden)
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	wantConsumers := map[string]map[string]bool{
		"newSchema56PostgresAdminPlaneStopChainCandidate(": {
			"schema56_postgres_admin_plane_stop_chain.go":        true,
			"schema56_postgres_external_admin_plane_provider.go": true,
		},
		"changeToStoppedWithExternalProvider(": {
			"schema56_postgres_external_admin_plane_lease.go":    true,
			"schema56_postgres_external_admin_plane_provider.go": true,
		},
	}
	for marker, allowedFiles := range wantConsumers {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(entry.Name()) != ".go" {
				continue
			}
			data, readErr := os.ReadFile(entry.Name())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if strings.Contains(string(data), marker) && !allowedFiles[entry.Name()] {
				t.Fatalf("unexpected provider capability consumer %s in %s", marker, entry.Name())
			}
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneCredentialHBAExecutorIsPrivateAndFixedOrder(t *testing.T) {
	t.Parallel()

	path := "schema56_postgres_external_admin_plane_credential_hba_executor.go"
	set := token.NewFileSet()
	parsed, err := parser.ParseFile(set, path, nil, parser.AllErrors)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range parsed.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if ast.IsExported(value.Name.Name) {
				t.Fatalf("exported credential/HBA function %q", value.Name.Name)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				switch item := specification.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(item.Name.Name) {
						t.Fatalf("exported credential/HBA type %q", item.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range item.Names {
						if ast.IsExported(name.Name) {
							t.Fatalf("exported credential/HBA value %q", name.Name)
						}
					}
				}
			}
		}
	}

	execute := schema56PostgresAdminPlaneFindFunction(t, parsed, "execute")
	positions := make(map[string][]token.Pos)
	forbiddenNodes := make([]string, 0)
	ast.Inspect(execute.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			if selector, ok := value.Fun.(*ast.SelectorExpr); ok {
				positions[selector.Sel.Name] = append(positions[selector.Sel.Name], value.Pos())
			} else if identifier, ok := value.Fun.(*ast.Ident); ok {
				positions[identifier.Name] = append(positions[identifier.Name], value.Pos())
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			forbiddenNodes = append(forbiddenNodes, "loop-or-goroutine")
		}
		return true
	})
	if len(forbiddenNodes) != 0 {
		t.Fatalf("credential/HBA executor gained retry or concurrency: %v", forbiddenNodes)
	}
	credential := positions["fenceExactCredentialSet"]
	hba := positions["closeExactHostAdmission"]
	if len(credential) != 1 || len(hba) != 1 || credential[0] >= hba[0] {
		t.Fatalf("credential/HBA call order = %v/%v", credential, hba)
	}

	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"sql.Open",
		"stdlib.OpenDB",
		"os.Getenv",
		"ALLOW_CONNECTIONS true",
		"LOGIN",
		"GRANT",
		"re-admission",
	} {
		if strings.Contains(string(source), forbidden) && forbidden != "re-admission" {
			t.Fatalf("credential/HBA executor contains forbidden capability %q", forbidden)
		}
	}

	leaseSource, err := os.ReadFile("schema56_postgres_external_admin_plane_lease.go")
	if err != nil {
		t.Fatal(err)
	}
	leaseParsed, err := parser.ParseFile(
		set,
		"schema56_postgres_external_admin_plane_lease.go",
		leaseSource,
		parser.AllErrors,
	)
	if err != nil {
		t.Fatal(err)
	}
	invoke := schema56PostgresAdminPlaneFindFunction(t, leaseParsed, "invoke")
	var executeCalls, stopCalls []token.Pos
	ast.Inspect(invoke.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch selector.Sel.Name {
			case "execute":
				executeCalls = append(executeCalls, call.Pos())
			case "changeToStopped":
				stopCalls = append(stopCalls, call.Pos())
			}
		}
		return true
	})
	if len(executeCalls) != 1 || len(stopCalls) != 1 || executeCalls[0] >= stopCalls[0] {
		t.Fatalf("external lease order execute/changeToStopped = %v/%v", executeCalls, stopCalls)
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	consumers := 0
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), "_test.go") || filepath.Ext(entry.Name()) != ".go" ||
			entry.Name() == filepath.Base(path) {
			continue
		}
		data, readErr := os.ReadFile(entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		if strings.Contains(string(data), "*schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate") {
			consumers++
			if entry.Name() != "schema56_postgres_external_admin_plane_provider.go" {
				t.Fatalf("unexpected credential/HBA executor consumer: %s", entry.Name())
			}
		}
	}
	if consumers != 1 {
		t.Fatalf("production credential/HBA executor consumers = %d, want 1", consumers)
	}
}

func schema56PostgresAdminPlaneFindFunction(
	t *testing.T,
	file *ast.File,
	name string,
) *ast.FuncDecl {
	t.Helper()
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok && function.Name.Name == name {
			return function
		}
	}
	t.Fatalf("function %q not found", name)
	return nil
}
