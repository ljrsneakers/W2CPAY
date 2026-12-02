package finalityanchorwitnessintentpgv2

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestPostgreSQLIntentStoreContractShapeV2(t *testing.T) {
	files, fileSet, directory := productionASTPGIntentV2(t)
	withTransaction := requireFunctionPGIntentV2(t, files, "WithLinearizableIntentCreation")
	calls := map[string]int{}
	ast.Inspect(withTransaction.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			calls[renderPGIntentV2(t, fileSet, value.Fun)]++
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("Store transaction must not loop, retry, or spawn: %T", value)
		}
		return true
	})
	for name, expected := range map[string]int{
		"store.starter.BeginTx": 1,
		"fn":                    1,
		"dbtx.Commit":           1,
	} {
		if calls[name] != expected {
			t.Fatalf("WithLinearizableIntentCreation call %s=%d want=%d", name, calls[name], expected)
		}
	}

	load := requireFunctionPGIntentV2(t, files, "LoadCurrentIntentAuthorityForUpdate")
	insert := requireFunctionPGIntentV2(t, files, "InsertOrLoadResolveOnlyIntent")
	if countCallsPGIntentV2(t, fileSet, load, "tx.db.QueryRow") != 1 ||
		countCallsPGIntentV2(t, fileSet, insert, "tx.db.QueryRow") != 1 {
		t.Fatal("each transaction method must issue exactly one fixed primitive call")
	}

	transactionSource, err := os.ReadFile(filepath.Join(directory, "transaction.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"insert_or_load_resolve_only_v2($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
		"tx.spec.PrincipalBindingSHA256",
		"MaximumDurableIntentDocumentV2",
	} {
		if !bytes.Contains(transactionSource, []byte(required)) {
			t.Fatalf("transaction adapter lost required ABI/boundary %q", required)
		}
	}
	forbiddenSQL := []string{"insert into ", "update ", "delete from ", "merge into ", "truncate "}
	for path, file := range files {
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				t.Fatal(unquoteErr)
			}
			if importPath == "net/http" || strings.Contains(importPath, "workflow") ||
				strings.Contains(importPath, "witnessclient") || strings.Contains(importPath, "witnesshttp") ||
				strings.Contains(importPath, "witnessadmission") || strings.Contains(importPath, "platform/migration") {
				t.Fatalf("PostgreSQL intent candidate imports forbidden authority %q in %s", importPath, path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			value, literalErr := strconv.Unquote(literal.Value)
			if literalErr != nil {
				return true
			}
			lower := strings.ToLower(value)
			for _, forbidden := range forbiddenSQL {
				if strings.Contains(lower, forbidden) {
					t.Fatalf("runtime Go embeds direct table DML %q in %s", forbidden, path)
				}
			}
			return true
		})
	}
	assertNoProductionImportPGIntentV2(t, directory)
}

func productionASTPGIntentV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate PostgreSQL intent AST test")
	}
	directory := filepath.Dir(source)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		file, parseErr := parser.ParseFile(fileSet, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		files[path] = file
	}
	return files, fileSet, directory
}

func requireFunctionPGIntentV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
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

func countCallsPGIntentV2(t *testing.T, fileSet *token.FileSet, function *ast.FuncDecl, name string) int {
	t.Helper()
	count := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && renderPGIntentV2(t, fileSet, call.Fun) == name {
			count++
		}
		return true
	})
	return count
}

func renderPGIntentV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func assertNoProductionImportPGIntentV2(t *testing.T, directory string) {
	t.Helper()
	internalRoot := filepath.Dir(directory)
	forbidden := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessintentpgv2"
	err := filepath.WalkDir(internalRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			filepath.Dir(path) == directory {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("production package imports isolated PostgreSQL intent candidate: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
