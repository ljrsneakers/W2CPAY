package finalityanchorwitnessrestorecontrollerpgv2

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

const restoreControllerPGImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorecontrollerpgv2"

func TestRestoreControllerPGV2PublicSurfaceCallGraphAndIsolationV2(t *testing.T) {
	directory := restoreControllerPGPackageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessrestorecontrollerpgv2"]
	if pkg == nil {
		t.Fatal("restore-controller PostgreSQL production package missing")
	}

	allowedImports := map[string]bool{
		"context": true, "crypto/ed25519": true, "errors": true, "fmt": true,
		"io": true, "regexp": true, "time": true,
		"github.com/jackc/pgx/v5":                                                  true,
		"github.com/jackc/pgx/v5/pgconn":                                           true,
		"github.com/jackc/pgx/v5/pgxpool":                                          true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2": true,
	}
	exportedFunctions := map[string]bool{}
	storeMethods := map[string]bool{}
	rotatorMethods := map[string]bool{}
	authorityMethods := map[string]bool{
		"WithCurrentControllerAuthorityV2": true,
		"ResolveControllerVerificationV2":  true,
		"RotateV2":                         true,
	}
	functions := map[string]*ast.FuncDecl{}
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("restore-controller PostgreSQL production import is not frozen: %q", path)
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
			switch restoreControllerPGReceiverNameV2(function) {
			case "StoreV2":
				if ast.IsExported(function.Name.Name) {
					storeMethods[function.Name.Name] = true
				}
			case "KeyRotatorV2":
				if ast.IsExported(function.Name.Name) {
					rotatorMethods[function.Name.Name] = true
				}
			}
			if authorityMethods[function.Name.Name] {
				functions[function.Name.Name] = function
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch value := node.(type) {
					case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
						t.Fatalf("restore-controller PostgreSQL authority %s retries or spawns: %T", function.Name.Name, value)
					}
					return true
				})
			}
		}
	}
	if len(exportedFunctions) != 2 || !exportedFunctions["New"] || !exportedFunctions["NewKeyRotatorV2"] {
		t.Fatalf("restore-controller PostgreSQL exported functions=%v", exportedFunctions)
	}
	if len(storeMethods) != 2 || !storeMethods["WithCurrentControllerAuthorityV2"] || !storeMethods["ResolveControllerVerificationV2"] {
		t.Fatalf("restore-controller PostgreSQL StoreV2 methods=%v", storeMethods)
	}
	if len(rotatorMethods) != 1 || !rotatorMethods["RotateV2"] {
		t.Fatalf("restore-controller PostgreSQL KeyRotatorV2 methods=%v", rotatorMethods)
	}

	restoreControllerPGAssertAuthorityShapeV2(t, set, functions)
	restoreControllerPGAssertNoProductionConsumersV2(t, directory)
}

func TestRestoreControllerPGV2SQLABIIsExactV2(t *testing.T) {
	if loadControllerAuthoritySQLV2 != "select controller_key_id,controller_key_generation,ed25519_public_key,verified_at_unix_micros\n"+
		"from w2cpay_finality_anchor_witness_restore_v2.load_current_controller_authority_v2($1,$2,$3,$4,$5,$6,$7)" {
		t.Fatalf("load controller authority SQL drifted: %s", loadControllerAuthoritySQLV2)
	}
	if recordVerifiedReconciliationSQLV2 != "select w2cpay_finality_anchor_witness_restore_v2.record_verified_reconciliation_v2(\n"+
		"$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)" {
		t.Fatalf("record verified reconciliation SQL drifted: %s", recordVerifiedReconciliationSQLV2)
	}
	if resolveVerifiedReconciliationSQLV2 != "select disposition,controller_key_id,controller_key_generation,ed25519_public_key,verified_at_unix_micros,valid_through_unix_micros\n"+
		"from w2cpay_finality_anchor_witness_restore_v2.resolve_verified_reconciliation_v2($1,$2,$3,$4,$5,$6,$7)" {
		t.Fatalf("resolve verified reconciliation SQL drifted: %s", resolveVerifiedReconciliationSQLV2)
	}
	if rotateControllerKeySQLV2 != "select w2cpay_finality_anchor_witness_restore_v2.rotate_controller_key_v2(\n"+
		"$1,$2,$3,$4,$5,$6,$7,$8)" {
		t.Fatalf("rotate controller key SQL drifted: %s", rotateControllerKeySQLV2)
	}
}

func restoreControllerPGAssertAuthorityShapeV2(t *testing.T, set *token.FileSet, functions map[string]*ast.FuncDecl) {
	t.Helper()
	withCurrent := functions["WithCurrentControllerAuthorityV2"]
	resolve := functions["ResolveControllerVerificationV2"]
	rotate := functions["RotateV2"]
	if withCurrent == nil || resolve == nil || rotate == nil {
		t.Fatalf("restore-controller PostgreSQL authority methods=%v", functions)
	}

	calls, positions := restoreControllerPGCallsV2(set, withCurrent)
	for name, want := range map[string]int{
		"store.pool.BeginTx":       1,
		"tx.Exec":                  1,
		"tx.QueryRow":              2,
		"fn":                       1,
		"verified.SnapshotV2":      1,
		"manifest.CanonicalCopyV2": 1,
		"manifest.SHA256V2":        1,
		"tx.Commit":                1,
		"tx.Rollback":              1,
	} {
		if calls[name] != want {
			t.Fatalf("restore-controller verification call count %s=%d want=%d", name, calls[name], want)
		}
	}
	ordered := []string{"store.pool.BeginTx", "tx.Exec", "tx.QueryRow", "fn", "verified.SnapshotV2", "manifest.CanonicalCopyV2", "manifest.SHA256V2", "tx.Commit"}
	restoreControllerPGAssertCallOrderV2(t, positions, ordered)
	restoreControllerPGAssertQuerySymbolsV2(t, set, withCurrent, []string{"loadControllerAuthoritySQLV2", "recordVerifiedReconciliationSQLV2"})
	restoreControllerPGRequireSQLLiteralV2(t, set, withCurrent, "tx.Exec", 1, restoreControllerTransactionConfigSQLV2)

	calls, positions = restoreControllerPGCallsV2(set, resolve)
	for name, want := range map[string]int{
		"store.pool.BeginTx": 1,
		"tx.QueryRow":        1,
		"tx.Rollback":        2,
		"tx.Commit":          0,
	} {
		if calls[name] != want {
			t.Fatalf("restore-controller resolution call count %s=%d want=%d", name, calls[name], want)
		}
	}
	restoreControllerPGAssertCallOrderV2(t, positions, []string{"store.pool.BeginTx", "tx.QueryRow"})
	restoreControllerPGAssertQuerySymbolsV2(t, set, resolve, []string{"resolveVerifiedReconciliationSQLV2"})

	calls, positions = restoreControllerPGCallsV2(set, rotate)
	for name, want := range map[string]int{
		"rotator.pool.BeginTx": 1,
		"tx.Exec":              1,
		"tx.QueryRow":          1,
		"tx.Commit":            1,
		"tx.Rollback":          1,
	} {
		if calls[name] != want {
			t.Fatalf("restore-controller rotation call count %s=%d want=%d", name, calls[name], want)
		}
	}
	restoreControllerPGAssertCallOrderV2(t, positions, []string{"rotator.pool.BeginTx", "tx.Exec", "tx.QueryRow", "tx.Commit"})
	restoreControllerPGAssertQuerySymbolsV2(t, set, rotate, []string{"rotateControllerKeySQLV2"})
	restoreControllerPGRequireSQLLiteralV2(t, set, rotate, "tx.Exec", 1, restoreControllerTransactionConfigSQLV2)
}

const restoreControllerTransactionConfigSQLV2 = "select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)"

func restoreControllerPGCallsV2(set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := restoreControllerPGRenderExpressionV2(set, call.Fun)
		calls[name]++
		if positions[name] == token.NoPos {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func restoreControllerPGAssertCallOrderV2(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("restore-controller PostgreSQL call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func restoreControllerPGAssertQuerySymbolsV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl, want []string) {
	t.Helper()
	got := []string{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || restoreControllerPGRenderExpressionV2(set, call.Fun) != "tx.QueryRow" {
			return true
		}
		if len(call.Args) < 2 {
			t.Fatal("restore-controller PostgreSQL QueryRow SQL argument missing")
		}
		identifier, ok := call.Args[1].(*ast.Ident)
		if !ok {
			t.Fatal("restore-controller PostgreSQL QueryRow must use one frozen SQL constant")
		}
		got = append(got, identifier.Name)
		return true
	})
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("restore-controller PostgreSQL query sequence=%v want=%v", got, want)
	}
}

func restoreControllerPGRequireSQLLiteralV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl, callName string, argument int, want string) {
	t.Helper()
	count := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || restoreControllerPGRenderExpressionV2(set, call.Fun) != callName {
			return true
		}
		count++
		if len(call.Args) <= argument {
			t.Fatalf("%s SQL argument is unavailable", callName)
		}
		literal, ok := call.Args[argument].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			t.Fatalf("%s SQL must remain one fixed string literal", callName)
		}
		value, err := strconv.Unquote(literal.Value)
		if err != nil || value != want {
			t.Fatalf("%s SQL drifted: %q", callName, value)
		}
		return true
	})
	if count != 1 {
		t.Fatalf("%s count=%d want=1", callName, count)
	}
}

func restoreControllerPGReceiverNameV2(function *ast.FuncDecl) string {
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

func restoreControllerPGAssertNoProductionConsumersV2(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	forbidden := []byte(restoreControllerPGImportPathV2)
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
		if bytes.Contains(raw, forbidden) {
			t.Fatalf("restore-controller PostgreSQL candidate has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func restoreControllerPGRenderExpressionV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return restoreControllerPGRenderExpressionV2(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return restoreControllerPGRenderExpressionV2(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func restoreControllerPGPackageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("restore-controller PostgreSQL caller unavailable")
	}
	return filepath.Dir(file)
}
