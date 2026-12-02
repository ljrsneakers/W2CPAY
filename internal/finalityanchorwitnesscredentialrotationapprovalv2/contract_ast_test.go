package finalityanchorwitnesscredentialrotationapprovalv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApprovalPackageIsolationV2(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	forbiddenImports := map[string]bool{
		"database/sql": true, "net": true, "net/http": true,
		"github.com/jackc/pgx/v5": true, "github.com/jackc/pgx/v5/pgxpool": true,
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Clean(entry.Name())
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		for _, imported := range file.Imports {
			name := strings.Trim(imported.Path.Value, `"`)
			if forbiddenImports[name] {
				t.Fatalf("approval core imports forbidden capability %q in %s", name, path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if ok && (selector.Sel.Name == "Rotate" || selector.Sel.Name == "RotateApproved") {
				t.Fatalf("approval core invokes rotation authority %s in %s", selector.Sel.Name, path)
			}
			return true
		})
	}
}
