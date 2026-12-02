package finalityanchorwitnessdispatchpgv2

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestProductionCallGraphAndImportIsolationV2(t *testing.T) {
	directory := packageDirectoryFixtureV2(t)
	files := productionFilesFixtureV2(t, directory)
	allowedInternalImports := map[string]bool{
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2":     true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":   true,
	}
	commitCalls, rollbackCalls, queryCalls, callbackCalls := 0, 0, 0, 0
	beginCalls, acquireCalls, execCalls := 0, 0, 0
	for path, file := range files {
		for _, imported := range file.Imports {
			value, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(value, "/internal/") && !allowedInternalImports[value] {
				t.Fatalf("adapter gained internal dependency %q in %s", value, path)
			}
			if strings.Contains(value, "finalityanchorwitnessclientv2") {
				t.Fatalf("adapter bypasses dispatch bridge with raw client import: %s", path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if identifier, ok := call.Fun.(*ast.Ident); ok && identifier.Name == "fn" {
				callbackCalls++
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch selector.Sel.Name {
			case "BeginTx":
				beginCalls++
			case "AcquireSignerForLockedCredentialV2":
				acquireCalls++
			case "Exec":
				execCalls++
			case "Commit":
				commitCalls++
			case "Rollback":
				rollbackCalls++
			case "Query":
				queryCalls++
			}
			return true
		})
	}
	if commitCalls != 0 || rollbackCalls != 1 || queryCalls != 1 || callbackCalls != 1 ||
		beginCalls != 2 || acquireCalls != 1 || execCalls != 1 {
		// BeginTx has one Store call plus the poolStarter adapter forwarding call.
		t.Fatalf("call graph drift: BeginTx=%d Exec=%d Acquire=%d Commit=%d Rollback=%d Query=%d callback=%d",
			beginCalls, execCalls, acquireCalls, commitCalls, rollbackCalls, queryCalls, callbackCalls)
	}

	storeMethod := methodFixtureV2(t, files, "WithCurrentEndpointForDispatch")
	ast.Inspect(storeMethod.Body, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("Store gained asynchronous or retry control flow: %T", node)
		}
		return true
	})

	locator := typeFixtureV2(t, files, "LockedCredentialLocatorV2")
	structure, ok := locator.Type.(*ast.StructType)
	if !ok {
		t.Fatal("LockedCredentialLocatorV2 is not a struct")
	}
	for _, field := range structure.Fields.List {
		for _, name := range field.Names {
			if name.IsExported() {
				t.Fatalf("credential locator exposes authority-bearing field %s", name.Name)
			}
		}
	}

	repositoryRoot := filepath.Dir(filepath.Dir(directory))
	adapterImport := "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchpgv2"
	err := filepath.WalkDir(repositoryRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != repositoryRoot {
				switch entry.Name() {
				case ".git", "vendor", "node_modules", "tests":
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			filepath.Dir(path) == directory {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(adapterImport)) {
			t.Fatalf("production package assembled isolated PG adapter: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestFixedSQLAndBudgetContractV2(t *testing.T) {
	if !strings.Contains(loadCurrentEndpointSQLV2, ".begin_current_endpoint_dispatch_v2(") ||
		!strings.Contains(loadCurrentEndpointSQLV2, "$12") ||
		!strings.Contains(loadCurrentEndpointSQLV2, "current_principal_binding_sha256") ||
		strings.Contains(loadCurrentEndpointSQLV2, ";") {
		t.Fatalf("load SQL ABI drifted: %q", loadCurrentEndpointSQLV2)
	}
	for _, required := range []string{
		"set_config('lock_timeout', '3s', true)",
		"set_config('statement_timeout', '4s', true)",
		"set_config('idle_in_transaction_session_timeout', '70s', true)",
		"set_config('synchronous_commit', 'on', true)",
	} {
		if !strings.Contains(configureDispatchTransactionSQLV2, required) {
			t.Fatalf("transaction configuration missing %q", required)
		}
	}
}

func packageDirectoryFixtureV2(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return directory
}

func productionFilesFixtureV2(t *testing.T, directory string) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	set := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") ||
			strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		file, parseErr := parser.ParseFile(set, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		files[path] = file
	}
	return files
}

func methodFixtureV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if ok && function.Recv != nil && function.Name.Name == name {
				return function
			}
		}
	}
	t.Fatalf("method %s not found", name)
	return nil
}

func typeFixtureV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, specification := range general.Specs {
				value, ok := specification.(*ast.TypeSpec)
				if ok && value.Name.Name == name {
					return value
				}
			}
		}
	}
	t.Fatalf("type %s not found", name)
	return nil
}
