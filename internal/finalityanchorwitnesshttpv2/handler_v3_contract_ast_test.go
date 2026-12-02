package finalityanchorwitnesshttpv2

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

const witnessHTTPImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshttpv2"

func TestHandlerV3ProductionCallShapeV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller unavailable")
	}
	path := filepath.Join(filepath.Dir(current), "handler_v3.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mutate *ast.FuncDecl
	for _, declaration := range file.Decls {
		function, isFunction := declaration.(*ast.FuncDecl)
		if isFunction && function.Name.Name == "mutateV3" {
			mutate = function
			break
		}
	}
	if mutate == nil || mutate.Body == nil {
		t.Fatal("mutateV3 missing")
	}
	executorCalls := 0
	legacyCalls := 0
	loops := 0
	goStatements := 0
	ast.Inspect(mutate.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			if selector, ok := value.Fun.(*ast.SelectorExpr); ok {
				switch selector.Sel.Name {
				case "ExecuteFencedMutationV3":
					executorCalls++
				case "executeV2":
					legacyCalls++
				}
			}
		case *ast.ForStmt, *ast.RangeStmt:
			loops++
		case *ast.GoStmt:
			goStatements++
		}
		return true
	})
	if executorCalls != 1 || legacyCalls != 0 || loops != 0 || goStatements != 0 {
		t.Fatalf(
			"executor=%d legacy=%d loops=%d goroutines=%d",
			executorCalls, legacyCalls, loops, goStatements,
		)
	}
}

func TestHandlerV3RoutingPromotionAndConsumerIsolationV3(t *testing.T) {
	directory := handlerV3PackageDirectoryV3(t)
	set := token.NewFileSet()
	path := filepath.Join(directory, "handler_v3.go")
	file, err := parser.ParseFile(set, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	functions := map[string]*ast.FuncDecl{}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if ok {
			functions[function.Name.Name] = function
		}
	}
	serve := functions["ServeHTTP"]
	advance := functions["advanceGenerationV3"]
	mutate := functions["mutateV3"]
	if serve == nil || advance == nil || mutate == nil {
		t.Fatal("HandlerV3 authority methods missing")
	}

	handlerV3AssertServeShapeV3(t, set, serve)
	handlerV3AssertAdvanceShapeV3(t, set, advance)
	handlerV3AssertMutationShapeV3(t, set, mutate)
	handlerV3AssertConsumersV3(t, directory)
}

func handlerV3AssertServeShapeV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := handlerV3CallsV3(t, set, function)
	for name, want := range map[string]int{
		"prepareResponseHeadersV2":           1,
		"handler.base.authenticateRequestV2": 1,
		"routePermissionV3":                  1,
		"entry.permitsV2":                    1,
		"validateFramingLimitV2":             1,
		"readBodyLimitV2":                    1,
		"handler.base.resolveV2":             1,
		"handler.advanceGenerationV3":        1,
		"handler.mutateV3":                   1,
	} {
		if calls[name] != want {
			t.Fatalf("HandlerV3 ServeHTTP call count %s=%d want=%d", name, calls[name], want)
		}
	}
	handlerV3AssertOrderV3(t, positions, []string{
		"prepareResponseHeadersV2", "handler.base.authenticateRequestV2", "routePermissionV3",
		"entry.permitsV2", "validateFramingLimitV2", "readBodyLimitV2",
		"handler.base.resolveV2", "handler.advanceGenerationV3", "handler.mutateV3",
	})
}

func handlerV3AssertAdvanceShapeV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := handlerV3CallsV3(t, set, function)
	for name, want := range map[string]int{
		"finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceRequestV3": 1,
		"request.FieldsV3":           1,
		"context.WithTimeout":        1,
		"handler.promoter.AdvanceV3": 1,
		"receipt.CanonicalCopyV3":    1,
		"writer.Write":               1,
	} {
		if calls[name] != want {
			t.Fatalf("HandlerV3 advance call count %s=%d want=%d", name, calls[name], want)
		}
	}
	handlerV3AssertOrderV3(t, positions, []string{
		"finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceRequestV3", "request.FieldsV3",
		"context.WithTimeout", "handler.promoter.AdvanceV3", "receipt.CanonicalCopyV3", "writer.Write",
	})
	if calls["handler.executor.ExecuteFencedMutationV3"] != 0 || calls["handler.base.executeV2"] != 0 {
		t.Fatalf("promotion route reached mutation authority: %v", calls)
	}
}

func handlerV3AssertMutationShapeV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := handlerV3CallsV3(t, set, function)
	for name, want := range map[string]int{
		"finalityanchorwitnesshafencev3.ParseCanonicalEnvelopeV3": 1,
		"envelope.MutationRequestV2":                              1,
		"finalityanchorexactresultv2.ParseCanonicalRequestV2":     1,
		"finalityanchorexactresultv2.MutationRequestSHA256":       1,
		"envelope.FieldsV3":                                       1,
		"context.WithTimeout":                                     1,
		"handler.executor.ExecuteFencedMutationV3":                1,
		"freezeOutcomeV2":                                         1,
		"handler.base.writeOutcomeV2":                             1,
	} {
		if calls[name] != want {
			t.Fatalf("HandlerV3 mutation call count %s=%d want=%d", name, calls[name], want)
		}
	}
	handlerV3AssertOrderV3(t, positions, []string{
		"finalityanchorwitnesshafencev3.ParseCanonicalEnvelopeV3", "envelope.MutationRequestV2",
		"finalityanchorexactresultv2.ParseCanonicalRequestV2", "finalityanchorexactresultv2.MutationRequestSHA256",
		"envelope.FieldsV3", "context.WithTimeout", "handler.executor.ExecuteFencedMutationV3",
		"freezeOutcomeV2", "handler.base.writeOutcomeV2",
	})
	if calls["handler.base.executeV2"] != 0 {
		t.Fatalf("V3 mutation reached legacy V2 authority: %v", calls)
	}
}

func handlerV3CallsV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := handlerV3RenderExpressionV3(set, value.Fun)
			calls[name]++
			if positions[name] == token.NoPos {
				positions[name] = value.Pos()
			}
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("HandlerV3 authority %s retries or spawns: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func handlerV3AssertOrderV3(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("HandlerV3 call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func handlerV3AssertConsumersV3(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	candidateIntegration := filepath.Join(repository, "tests", "candidates", "finality_anchor_exact_ledger_pg_v2", "integration")
	allowed := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnesshafencepgv3"): true,
		candidateIntegration: true,
	}
	forbidden := []byte(witnessHTTPImportPathV2)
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
		if bytes.Contains(raw, forbidden) && !allowed[filepath.Dir(path)] {
			t.Fatalf("Witness HTTP V3 has an unauthorized production consumer: %s", path)
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, raw, 0)
		if parseErr != nil {
			return parseErr
		}
		localName := ""
		for _, imported := range file.Imports {
			value, quoteErr := strconv.Unquote(imported.Path.Value)
			if quoteErr != nil {
				return quoteErr
			}
			if value != witnessHTTPImportPathV2 {
				continue
			}
			localName = "finalityanchorwitnesshttpv2"
			if imported.Name != nil {
				if imported.Name.Name == "." || imported.Name.Name == "_" {
					t.Fatalf("Witness HTTP V3 production import cannot hide its identity: %s", path)
				}
				localName = imported.Name.Name
			}
		}
		if localName != "" {
			ast.Inspect(file, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				identifier, isIdentifier := selectorXHandlerV3(selector)
				if !ok || !isIdentifier || identifier.Name != localName {
					return true
				}
				switch selector.Sel.Name {
				case "NewHandlerV3", "NewHandlerV3WithPromotion", "NewServerV3":
					if filepath.Dir(path) != candidateIntegration {
						t.Fatalf("Witness HTTP V3 constructor is referenced outside the exact disposable integration: %s", path)
					}
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func selectorXHandlerV3(selector *ast.SelectorExpr) (*ast.Ident, bool) {
	if selector == nil {
		return nil, false
	}
	identifier, ok := selector.X.(*ast.Ident)
	return identifier, ok
}

func handlerV3RenderExpressionV3(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return handlerV3RenderExpressionV3(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return handlerV3RenderExpressionV3(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func handlerV3PackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("HandlerV3 caller unavailable")
	}
	return filepath.Dir(current)
}
