package finalityanchorwitnessstartupgatev3

import (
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

func TestStartupGateCoreContractV3(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller unavailable")
	}
	directory := filepath.Dir(file)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool { return !strings.HasSuffix(info.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"context": true, "errors": true, "reflect": true, "sync": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3":       true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2":         true,
	}
	var open, closeFunction *ast.FuncDecl
	for _, source := range packages["finalityanchorwitnessstartupgatev3"].Files {
		for _, imported := range source.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowed[path] {
				t.Fatalf("production import is not frozen: %s", path)
			}
		}
		for _, declaration := range source.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if function.Name.Name == "OpenV3" {
				open = function
			}
			if function.Name.Name == "Close" {
				closeFunction = function
			}
		}
	}
	if open == nil || closeFunction == nil {
		t.Fatal("OpenV3 or Close missing")
	}
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(open.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("startup OpenV3 retries or spawns: %T", value)
		case *ast.CallExpr:
			name := expressionV3(value.Fun)
			calls[name]++
			if _, exists := positions[name]; !exists {
				positions[name] = value.Pos()
			}
		}
		return true
	})
	for name, count := range map[string]int{
		"g.authority.AcquireCurrentFenceV3": 1,
		"fence.Close":                       1,
		"fence.EvidenceV3":                  1,
		"g.resolver.ResolveV3":              1,
		"assemble":                          1,
		"opened.Close":                      1,
	} {
		if calls[name] != count {
			t.Fatalf("%s calls=%d want=%d", name, calls[name], count)
		}
	}
	if positions["g.authority.AcquireCurrentFenceV3"] >= positions["fence.EvidenceV3"] || positions["fence.EvidenceV3"] >= positions["g.resolver.ResolveV3"] || positions["g.resolver.ResolveV3"] >= positions["assemble"] {
		t.Fatal("startup authority order changed")
	}
	closeCalls := map[string]int{}
	closePositions := map[string]token.Pos{}
	ast.Inspect(closeFunction.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("startup Close retries or spawns: %T", value)
		case *ast.CallExpr:
			name := expressionV3(value.Fun)
			closeCalls[name]++
			if _, exists := closePositions[name]; !exists {
				closePositions[name] = value.Pos()
			}
		}
		return true
	})
	if closeCalls["opened.runtime.Close"] != 1 || closeCalls["opened.fence.Close"] != 1 ||
		closePositions["opened.runtime.Close"] >= closePositions["opened.fence.Close"] {
		t.Fatal("runtime must close exactly once before fence")
	}
}

func TestStartupGateHasNoProductionAssemblyV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("startup gate caller unavailable")
	}
	startupDirectory := filepath.Dir(current)
	repository := filepath.Dir(filepath.Dir(startupDirectory))
	enablePGDirectory := filepath.Join(repository, "internal", "finalityanchorwitnesspromotionenablepgv3")
	protected := map[string]map[string]bool{
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3": {
			startupDirectory:  true,
			enablePGDirectory: true,
		},
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablepgv3": {},
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessstartupgatev3":       {},
	}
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
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		for _, imported := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			consumers, guarded := protected[importPath]
			if unquoteErr != nil || !guarded {
				continue
			}
			if !consumers[filepath.Dir(path)] {
				t.Fatalf("restore startup authority has an unauthorized production consumer: %s imports %s", path, importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func expressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := expressionV3(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	default:
		return ""
	}
}
