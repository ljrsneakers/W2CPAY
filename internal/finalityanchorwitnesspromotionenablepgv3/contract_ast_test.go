package finalityanchorwitnesspromotionenablepgv3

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

func TestPromotionEnablePGContractV3(t *testing.T) {
	directory := promotionEnablePackageDirectoryV3(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesspromotionenablepgv3"]
	if pkg == nil {
		t.Fatal("production package missing")
	}
	allowedImports := map[string]bool{
		"context": true, "crypto/sha256": true, "encoding/hex": true, "errors": true,
		"io": true, "regexp": true, "time": true,
		"github.com/jackc/pgx/v5": true, "github.com/jackc/pgx/v5/pgconn": true,
		"github.com/jackc/pgx/v5/pgxpool":                                                  true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3": true,
	}
	var enable, resolve *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, _ := strconv.Unquote(imported.Path.Value)
			if !allowedImports[path] {
				t.Fatalf("production import is not frozen: %s", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch function.Name.Name {
			case "EnableWithExactPromotionV3":
				enable = function
			case "ResolveEnableV3":
				resolve = function
			}
		}
	}
	if enable == nil || resolve == nil {
		t.Fatal("store methods missing")
	}
	assertPromotionEnableCallsV3(t, set, enable, map[string]int{
		"s.pool.BeginTx": 1, "tx.QueryRow": 1, "tx.Commit": 1,
	})
	assertPromotionEnableCallsV3(t, set, resolve, map[string]int{
		"s.pool.BeginTx": 1, "tx.QueryRow": 1, "tx.Commit": 0,
	})
	assertPromotionEnableRepositoryIsolationV3(t, directory)
}

func assertPromotionEnableCallsV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl, want map[string]int) {
	t.Helper()
	calls := map[string]int{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			calls[promotionEnableExpressionV3(value.Fun)]++
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("%s contains retry, loop, or goroutine", function.Name.Name)
		}
		return true
	})
	for name, count := range want {
		if calls[name] != count {
			t.Fatalf("%s call %s=%d want=%d all=%v", function.Name.Name, name, calls[name], count, calls)
		}
	}
	_ = set
}

func promotionEnableExpressionV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		prefix := promotionEnableExpressionV3(value.X)
		if prefix == "" {
			return value.Sel.Name
		}
		return prefix + "." + value.Sel.Name
	}
	return ""
}

func assertPromotionEnableRepositoryIsolationV3(t *testing.T, directory string) {
	t.Helper()
	root := filepath.Dir(filepath.Dir(directory))
	needle := []byte("github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablepgv3")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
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
		if bytes.Contains(raw, needle) {
			t.Fatalf("production package imports isolated promotion-enable adapter: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func promotionEnablePackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller unavailable")
	}
	return filepath.Dir(file)
}
