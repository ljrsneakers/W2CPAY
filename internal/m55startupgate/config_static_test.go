package m55startupgate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProductionFilesDoNotParseDSNOrReadProcessEnvironment(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(".", entry.Name())
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{}
		for _, spec := range file.Imports {
			importPath := strings.Trim(spec.Path.Value, `"`)
			if spec.Name != nil && spec.Name.Name == "." && (importPath == "os" || importPath == "database/sql" || strings.HasPrefix(importPath, "github.com/jackc/pgx/v5")) {
				t.Errorf("forbidden dot import in %s: %s", entry.Name(), importPath)
			}
			name := filepath.Base(importPath)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports[name] = importPath
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok {
				return true
			}
			path := imports[pkg.Name]
			forbidden := path == "github.com/jackc/pgx/v5/pgxpool" && (selector.Sel.Name == "ParseConfig" || selector.Sel.Name == "New") || path == "github.com/jackc/pgx/v5" && selector.Sel.Name == "Connect" || path == "github.com/jackc/pgx/v5/pgconn" && (strings.HasPrefix(selector.Sel.Name, "ParseConfig") || selector.Sel.Name == "Connect") || path == "database/sql" && (selector.Sel.Name == "Open" || selector.Sel.Name == "OpenDB") || path == "os" && (selector.Sel.Name == "Getenv" || selector.Sel.Name == "LookupEnv" || selector.Sel.Name == "Environ" || selector.Sel.Name == "Setenv" || selector.Sel.Name == "Unsetenv" || selector.Sel.Name == "Clearenv")
			if forbidden {
				t.Errorf("forbidden ambient/DSN call in %s: %s.%s", entry.Name(), pkg.Name, selector.Sel.Name)
			}
			return true
		})
	}
}
