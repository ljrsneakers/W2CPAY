package finalityanchorwitnesspromotionpgv3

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

const promotionPGImportPathV3 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionpgv3"

func TestPromotionPGV3PublicSurfaceCallGraphAndIsolationV3(t *testing.T) {
	directory := promotionPGPackageDirectoryV3(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesspromotionpgv3"]
	if pkg == nil {
		t.Fatal("promotion PostgreSQL production package missing")
	}

	allowedImports := map[string]bool{
		"context": true, "crypto/ed25519": true, "errors": true,
		"io": true, "regexp": true, "time": true,
		"github.com/jackc/pgx/v5":         true,
		"github.com/jackc/pgx/v5/pgconn":  true,
		"github.com/jackc/pgx/v5/pgxpool": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3": true,
	}
	exportedFunctions := map[string]bool{}
	storeMethods := map[string]bool{}
	transactionMethods := map[string]bool{}
	authorityMethods := map[string]bool{
		"WithAdvanceTransactionV3":               true,
		"LoadCurrentAdvanceAuthorityForUpdateV3": true,
		"PersistAdvanceReceiptV3":                true,
		"ResolveAdvanceV3":                       true,
	}
	functions := map[string]*ast.FuncDecl{}
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("promotion PostgreSQL production import is not frozen: %q", path)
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
			switch promotionPGReceiverNameV3(function) {
			case "StoreV3":
				if ast.IsExported(function.Name.Name) {
					storeMethods[function.Name.Name] = true
				}
			case "transactionV3":
				if ast.IsExported(function.Name.Name) {
					transactionMethods[function.Name.Name] = true
				}
			}
			if authorityMethods[function.Name.Name] {
				functions[function.Name.Name] = function
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch value := node.(type) {
					case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
						t.Fatalf("promotion PostgreSQL authority %s retries or spawns: %T", function.Name.Name, value)
					}
					return true
				})
			}
		}
	}
	if len(exportedFunctions) != 1 || !exportedFunctions["New"] {
		t.Fatalf("promotion PostgreSQL exported functions=%v", exportedFunctions)
	}
	if len(storeMethods) != 2 || !storeMethods["WithAdvanceTransactionV3"] || !storeMethods["ResolveAdvanceV3"] {
		t.Fatalf("promotion PostgreSQL StoreV3 methods=%v", storeMethods)
	}
	if len(transactionMethods) != 2 || !transactionMethods["LoadCurrentAdvanceAuthorityForUpdateV3"] || !transactionMethods["PersistAdvanceReceiptV3"] {
		t.Fatalf("promotion PostgreSQL transactionV3 methods=%v", transactionMethods)
	}

	promotionPGAssertAuthorityShapeV3(t, set, functions)
	promotionPGAssertNoProductionConsumersV3(t, directory)
}

func TestPromotionPGV3SQLABIIsExactV3(t *testing.T) {
	if loadSQLV3 != "select deployment_root_id,current_cluster_epoch,current_authorization_generation,witness_key_id,ed25519_public_key,database_now_unix_micros\n"+
		"from w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3($1,$2,$3,$4,$5,$6,$7,$8,$9)" {
		t.Fatalf("promotion load SQL drifted: %s", loadSQLV3)
	}
	if persistSQLV3 != "select w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)" {
		t.Fatalf("promotion persist SQL drifted: %s", persistSQLV3)
	}
	if resolveSQLV3 != "select disposition,witness_key_id,ed25519_public_key,receipt_raw,database_now_unix_micros\n"+
		"from w2cpay_finality_anchor_exact_ledger_pg_v2.resolve_generation_advance_v3($1,$2,$3)" {
		t.Fatalf("promotion resolve SQL drifted: %s", resolveSQLV3)
	}
}

func promotionPGAssertAuthorityShapeV3(t *testing.T, set *token.FileSet, functions map[string]*ast.FuncDecl) {
	t.Helper()
	withAdvance := functions["WithAdvanceTransactionV3"]
	load := functions["LoadCurrentAdvanceAuthorityForUpdateV3"]
	persist := functions["PersistAdvanceReceiptV3"]
	resolve := functions["ResolveAdvanceV3"]
	if withAdvance == nil || load == nil || persist == nil || resolve == nil {
		t.Fatalf("promotion PostgreSQL authority methods=%v", functions)
	}

	calls, positions := promotionPGCallsV3(set, withAdvance)
	for name, want := range map[string]int{
		"request.FieldsV3": 1,
		"s.pool.BeginTx":   1,
		"tx.Exec":          1,
		"fn":               1,
		"tx.Commit":        1,
		"tx.Rollback":      1,
	} {
		if calls[name] != want {
			t.Fatalf("promotion transaction call count %s=%d want=%d", name, calls[name], want)
		}
	}
	promotionPGAssertCallOrderV3(t, positions, []string{"request.FieldsV3", "s.pool.BeginTx", "tx.Exec", "fn", "tx.Commit"})
	promotionPGRequireSQLLiteralV3(t, set, withAdvance, "tx.Exec", 1, promotionTransactionConfigSQLV3)

	calls, positions = promotionPGCallsV3(set, load)
	for name, want := range map[string]int{
		"t.request.SHA256V3":      1,
		"request.SHA256V3":        1,
		"request.FieldsV3":        1,
		"request.CanonicalCopyV3": 1,
		"t.tx.QueryRow":           1,
		"finalityanchorwitnesspromotionv3.NewLockedAdvanceAuthorityV3": 1,
	} {
		if calls[name] != want {
			t.Fatalf("promotion load call count %s=%d want=%d", name, calls[name], want)
		}
	}
	promotionPGAssertCallOrderV3(t, positions, []string{"t.request.SHA256V3", "request.SHA256V3", "request.FieldsV3", "request.CanonicalCopyV3", "t.tx.QueryRow", "finalityanchorwitnesspromotionv3.NewLockedAdvanceAuthorityV3"})
	promotionPGAssertQuerySymbolsV3(t, set, load, "t.tx.QueryRow", []string{"loadSQLV3"})

	calls, positions = promotionPGCallsV3(set, persist)
	for name, want := range map[string]int{
		"request.FieldsV3":        1,
		"request.SHA256V3":        1,
		"receipt.FieldsV3":        1,
		"request.CanonicalCopyV3": 1,
		"receipt.CanonicalCopyV3": 1,
		"t.tx.QueryRow":           1,
	} {
		if calls[name] != want {
			t.Fatalf("promotion persist call count %s=%d want=%d", name, calls[name], want)
		}
	}
	promotionPGAssertCallOrderV3(t, positions, []string{"request.FieldsV3", "request.SHA256V3", "receipt.FieldsV3", "request.CanonicalCopyV3", "receipt.CanonicalCopyV3", "t.tx.QueryRow"})
	promotionPGAssertQuerySymbolsV3(t, set, persist, "t.tx.QueryRow", []string{"persistSQLV3"})

	calls, positions = promotionPGCallsV3(set, resolve)
	for name, want := range map[string]int{
		"request.FieldsV3":        1,
		"request.SHA256V3":        1,
		"request.CanonicalCopyV3": 1,
		"s.pool.BeginTx":          1,
		"tx.QueryRow":             1,
		"tx.Rollback":             2,
		"tx.Commit":               0,
	} {
		if calls[name] != want {
			t.Fatalf("promotion resolution call count %s=%d want=%d", name, calls[name], want)
		}
	}
	promotionPGAssertCallOrderV3(t, positions, []string{"request.FieldsV3", "request.SHA256V3", "request.CanonicalCopyV3", "s.pool.BeginTx", "tx.QueryRow"})
	promotionPGAssertQuerySymbolsV3(t, set, resolve, "tx.QueryRow", []string{"resolveSQLV3"})
}

const promotionTransactionConfigSQLV3 = "select set_config('synchronous_commit','on',true),set_config('statement_timeout','8s',true),set_config('lock_timeout','4s',true)"

func promotionPGCallsV3(set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := promotionPGRenderExpressionV3(set, call.Fun)
		calls[name]++
		if positions[name] == token.NoPos {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func promotionPGAssertCallOrderV3(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("promotion PostgreSQL call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func promotionPGAssertQuerySymbolsV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl, callName string, want []string) {
	t.Helper()
	got := []string{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || promotionPGRenderExpressionV3(set, call.Fun) != callName {
			return true
		}
		if len(call.Args) < 2 {
			t.Fatalf("%s SQL argument missing", callName)
		}
		identifier, ok := call.Args[1].(*ast.Ident)
		if !ok {
			t.Fatalf("%s must use one frozen SQL constant", callName)
		}
		got = append(got, identifier.Name)
		return true
	})
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("promotion PostgreSQL query sequence=%v want=%v", got, want)
	}
}

func promotionPGRequireSQLLiteralV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl, callName string, argument int, want string) {
	t.Helper()
	count := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || promotionPGRenderExpressionV3(set, call.Fun) != callName {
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

func promotionPGReceiverNameV3(function *ast.FuncDecl) string {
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

func promotionPGAssertNoProductionConsumersV3(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	forbidden := []byte(promotionPGImportPathV3)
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
			t.Fatalf("promotion PostgreSQL candidate has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func promotionPGRenderExpressionV3(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return promotionPGRenderExpressionV3(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return promotionPGRenderExpressionV3(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func promotionPGPackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("promotion PostgreSQL caller unavailable")
	}
	return filepath.Dir(file)
}
