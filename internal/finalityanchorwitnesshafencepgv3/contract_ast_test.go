package finalityanchorwitnesshafencepgv3

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const haFencePGImportPathV3 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencepgv3"

func TestHAFencePGV3PublicSurfaceCallGraphAndIsolationV3(t *testing.T) {
	directory := haFencePGPackageDirectoryV3(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesshafencepgv3"]
	if pkg == nil {
		t.Fatal("HA fence PostgreSQL production package missing")
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true,
		"github.com/jackc/pgx/v5/pgxpool":                                          true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2":  true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2":    true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2":    true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshttpv2":    true,
	}
	exportedFunctions := map[string]bool{}
	executorMethods := map[string]bool{}
	var constructor, execute *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("HA fence PostgreSQL production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if function.Recv == nil && ast.IsExported(function.Name.Name) {
				exportedFunctions[function.Name.Name] = true
			}
			if haFencePGReceiverNameV3(function) == "ExecutorV3" && ast.IsExported(function.Name.Name) {
				executorMethods[function.Name.Name] = true
			}
			switch function.Name.Name {
			case "New":
				constructor = function
			case "ExecuteFencedMutationV3":
				execute = function
			}
		}
	}
	if len(exportedFunctions) != 1 || !exportedFunctions["New"] || constructor == nil {
		t.Fatalf("HA fence PostgreSQL exported functions=%v", exportedFunctions)
	}
	if len(executorMethods) != 1 || !executorMethods["ExecuteFencedMutationV3"] || execute == nil {
		t.Fatalf("HA fence PostgreSQL ExecutorV3 methods=%v", executorMethods)
	}

	for _, function := range []*ast.FuncDecl{constructor, execute} {
		ast.Inspect(function.Body, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
				t.Fatalf("HA fence PostgreSQL authority %s retries or spawns: %T", function.Name.Name, value)
			}
			return true
		})
	}
	executeCalls, positions := haFencePGCallsV3(set, execute)
	for name, want := range map[string]int{
		"finalityanchorexactresultv2.ParseCanonicalRequestV2": 1,
		"envelope.FieldsV3":                                 1,
		"envelope.MutationRequestV2":                        1,
		"finalityanchorexactresultv2.MutationRequestSHA256": 1,
		"executor.storeFactory":                             1,
		"finalityanchorexactledgerv2.NewEngineV2":           1,
		"engine.Execute":                                    1,
	} {
		if executeCalls[name] != want {
			t.Fatalf("HA fence PostgreSQL call count %s=%d want=%d", name, executeCalls[name], want)
		}
	}
	ordered := []string{
		"finalityanchorexactresultv2.ParseCanonicalRequestV2", "envelope.FieldsV3",
		"envelope.MutationRequestV2", "finalityanchorexactresultv2.MutationRequestSHA256",
		"executor.storeFactory", "finalityanchorexactledgerv2.NewEngineV2", "engine.Execute",
	}
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("HA fence PostgreSQL call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
	constructorCalls, _ := haFencePGCallsV3(set, constructor)
	if constructorCalls["finalityanchorexactledgerpgv2.NewFencedStoreV3"] != 1 ||
		executeCalls["finalityanchorexactledgerpgv2.NewFencedStoreV3"] != 0 {
		t.Fatalf("request-scoped fenced Store factory drifted: constructor=%v execute=%v", constructorCalls, executeCalls)
	}
	haFencePGAssertRepositoryIsolationV3(t, directory)
}

func haFencePGCallsV3(set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := haFencePGRenderExpressionV3(set, call.Fun)
		calls[name]++
		if positions[name] == token.NoPos {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func haFencePGReceiverNameV3(function *ast.FuncDecl) string {
	if function.Recv == nil || len(function.Recv.List) != 1 {
		return ""
	}
	typeExpression := function.Recv.List[0].Type
	if pointer, ok := typeExpression.(*ast.StarExpr); ok {
		typeExpression = pointer.X
	}
	identifier, _ := typeExpression.(*ast.Ident)
	if identifier == nil {
		return ""
	}
	return identifier.Name
}

func haFencePGAssertRepositoryIsolationV3(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowedConsumer := filepath.Join(repository, "tests", "candidates", "finality_anchor_exact_ledger_pg_v2", "integration", "fenced_v3.go")
	forbidden := []byte(haFencePGImportPathV3)
	err := filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Dir(path) == directory || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, forbidden) && filepath.Clean(path) != filepath.Clean(allowedConsumer) {
			t.Fatalf("HA fence PostgreSQL candidate has an unauthorized consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func haFencePGRenderExpressionV3(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return haFencePGRenderExpressionV3(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return haFencePGRenderExpressionV3(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func haFencePGPackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("HA fence PostgreSQL caller unavailable")
	}
	return filepath.Dir(file)
}
