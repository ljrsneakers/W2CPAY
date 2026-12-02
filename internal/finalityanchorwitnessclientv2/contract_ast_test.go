package finalityanchorwitnessclientv2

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

func TestProductionASTIsolationAndOneShotMutationV2(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	fileSet := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(fileSet, filepath.Clean(name), nil, 0)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		files[name] = parsed
		for _, imported := range parsed.Imports {
			path, quoteErr := strconv.Unquote(imported.Path.Value)
			if quoteErr != nil {
				t.Fatal(quoteErr)
			}
			for _, forbidden := range []string{
				"net/" + "http",
				"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchor" + "recovery",
				"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchor" + "client",
				"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchor" + "workflow",
			} {
				if path == forbidden {
					t.Fatalf("production import %q in %s", path, name)
				}
			}
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, _ := strconv.Unquote(literal.Value)
			if strings.Contains(value, "/"+"latest") {
				t.Fatalf("latest fallback literal in %s", name)
			}
			return true
		})
	}
	mutate := findFunctionV2(t, files, "mutateV2")
	postCalls := 0
	ast.Inspect(mutate.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("mutation contains a retry loop: %T", value)
		case *ast.CallExpr:
			if selectorNameV2(value.Fun) == "postOnceV2" {
				postCalls++
			}
		}
		return true
	})
	if postCalls != 1 {
		t.Fatalf("mutateV2 postOnceV2 calls=%d want=1", postCalls)
	}
	resolve := findFunctionV2(t, files, "resolveLoopV2")
	resolveCalls := 0
	ast.Inspect(resolve.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || selectorNameV2(call.Fun) != "postOnceV2" {
			return true
		}
		resolveCalls++
		if len(call.Args) < 2 {
			t.Fatal("Resolve postOnceV2 has no path")
		}
		identifier, ok := call.Args[1].(*ast.Ident)
		if !ok || identifier.Name != "ResolvePathV2" {
			t.Fatal("Resolve loop can call a non-Resolve path")
		}
		return true
	})
	if resolveCalls != 1 {
		t.Fatalf("resolveLoopV2 postOnceV2 calls=%d want=1 loop site", resolveCalls)
	}
}

func TestPromotionV3IsOneShotAndHasNoProductionCallerV2(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	fileSet := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(fileSet, filepath.Clean(name), nil, 0)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		files[name] = parsed
	}
	promotion := findFunctionV2(t, files, "AdvanceGenerationV3")
	postCalls := 0
	ast.Inspect(promotion.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("promotion retries or spawns: %T", value)
		case *ast.CallExpr:
			if selectorNameV2(value.Fun) != "postOnceV2" {
				return true
			}
			postCalls++
			if len(value.Args) < 2 {
				t.Fatal("promotion postOnceV2 has no path")
			}
			path, ok := value.Args[1].(*ast.Ident)
			if !ok || path.Name != "AdvanceGenerationPathV3" {
				t.Fatal("promotion can call a non-promotion path")
			}
		}
		return true
	})
	if postCalls != 1 {
		t.Fatalf("AdvanceGenerationV3 postOnceV2 calls=%d want=1", postCalls)
	}

	directory, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	repository := filepath.Dir(filepath.Dir(directory))
	clientImport := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessclientv2"
	allowedClientConsumer := filepath.Join(repository, "internal", "finalityanchorwitnessdispatchv2")
	err = filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if filepath.Dir(path) == directory {
			return nil
		}
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		for _, imported := range parsed.Imports {
			value, quoteErr := strconv.Unquote(imported.Path.Value)
			if quoteErr != nil {
				return quoteErr
			}
			if value == clientImport && filepath.Dir(path) != allowedClientConsumer {
				t.Fatalf("raw Witness client has an unauthorized production consumer: %s", path)
			}
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if ok && selector.Sel.Name == "AdvanceGenerationV3" {
				t.Fatalf("promotion client method is referenced by unauthorized production code: %s", path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func findFunctionV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && function.Name.Name == name {
				return function
			}
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

func selectorNameV2(expression ast.Expr) string {
	selector, ok := expression.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	return selector.Sel.Name
}
