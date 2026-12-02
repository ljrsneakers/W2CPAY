package finalityanchorwitnessworkflowauthoritypgv2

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

const workflowAuthorityImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthoritypgv2"

func TestWorkflowAuthorityPGV2HasNoProductionConsumerOrOperationalDriftV2(t *testing.T) {
	directory := workflowAuthorityPackageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessworkflowauthoritypgv2"]
	if pkg == nil {
		t.Fatal("workflow authority PostgreSQL production package missing")
	}

	allowedImports := map[string]bool{
		"context": true, "errors": true, "io": true, "net": true, "time": true,
		"github.com/jackc/pgx/v5":         true,
		"github.com/jackc/pgx/v5/pgconn":  true,
		"github.com/jackc/pgx/v5/pgxpool": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2": true,
	}
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]string{}
	exportedInterfaceMethods := map[string]string{}
	exportedSignatures := map[string]string{}
	var apply *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("workflow authority PostgreSQL production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				workflowAuthorityPGCollectExportedDeclarationV2(
					declaration, exportedTypes, exportedAliases, exportedConstants, exportedVariables,
					exportedFields, exportedInterfaceMethods,
				)
				continue
			}
			if ast.IsExported(function.Name.Name) {
				if function.Recv == nil {
					exportedFunctions[function.Name.Name] = true
					exportedSignatures[function.Name.Name] = workflowAuthorityPGFunctionTypeV2(function.Type)
				} else {
					receiver := workflowAuthorityPGReceiverV2(function)
					if ast.IsExported(receiver) {
						exportedMethods[receiver+"."+function.Name.Name] = true
						exportedSignatures[receiver+"."+function.Name.Name] = workflowAuthorityPGFunctionTypeV2(function.Type)
					}
				}
			}
			if function.Name.Name == "ApplyOrResolve" {
				apply = function
			}
			if function.Body != nil {
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch value := node.(type) {
					case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
						t.Fatalf("workflow authority PostgreSQL production function %s retries or spawns: %T", function.Name.Name, value)
					}
					return true
				})
			}
		}
	}
	if len(exportedFunctions) != 1 || !exportedFunctions["New"] {
		t.Fatalf("workflow authority PostgreSQL exported functions=%v", exportedFunctions)
	}
	if len(exportedMethods) != 1 || !exportedMethods["StoreV2.ApplyOrResolve"] || apply == nil {
		t.Fatalf("workflow authority PostgreSQL exported methods=%v", exportedMethods)
	}
	workflowAuthorityPGAssertExactNamesV2(t, "types", exportedTypes, []string{"ConfigV2", "StoreV2"})
	workflowAuthorityPGAssertExactNamesV2(t, "aliases", exportedAliases, nil)
	workflowAuthorityPGAssertExactNamesV2(t, "constants", exportedConstants, []string{"ModeWorkflowAuthorityV2"})
	workflowAuthorityPGAssertExactNamesV2(t, "variables", exportedVariables, nil)
	workflowAuthorityPGAssertExactStringsV2(t, "fields", exportedFields, map[string]string{
		"ConfigV2.BusinessRootID": "string", "ConfigV2.Mode": "string",
	})
	workflowAuthorityPGAssertExactStringsV2(t, "interface methods", exportedInterfaceMethods, nil)
	workflowAuthorityPGAssertExactStringsV2(t, "signatures", exportedSignatures, map[string]string{
		"New":                    "func(*pgxpool.Pool,ConfigV2)(*StoreV2,error)",
		"StoreV2.ApplyOrResolve": "func(context.Context,core.EffectHandleV2)core.ResultV2",
	})

	calls, positions := workflowAuthorityCallsV2(set, apply)
	for name, want := range map[string]int{
		"handle.FieldsV2":                    1,
		"store.pool.BeginTx":                 1,
		"tx.Exec":                            1,
		"tx.QueryRow":                        1,
		"core.ParseCanonicalEffectReceiptV2": 1,
		"receipt.FieldsV2":                   1,
		"tx.Commit":                          1,
		"core.NewAppliedResultV2":            1,
		"tx.Rollback":                        2,
	} {
		if calls[name] != want {
			t.Fatalf("workflow authority call count %s=%d want=%d", name, calls[name], want)
		}
	}
	ordered := []string{
		"handle.FieldsV2", "store.pool.BeginTx", "tx.Exec", "tx.QueryRow",
		"core.ParseCanonicalEffectReceiptV2", "receipt.FieldsV2", "tx.Commit",
		"core.NewAppliedResultV2",
	}
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("workflow authority call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
	workflowAuthorityRequireSQLLiteralV2(t, set, apply, "tx.Exec", 1,
		"select set_config('statement_timeout','7000',true),set_config('lock_timeout','5000',true),set_config('idle_in_transaction_session_timeout','12000',true),set_config('synchronous_commit','on',true)")
	workflowAuthorityRequireSQLLiteralV2(t, set, apply, "tx.QueryRow", 1,
		"select status,receipt_raw,commit_required from w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2($1,$2)")
	workflowAuthorityAssertNoProductionConsumersV2(t, directory)
}

func workflowAuthorityPGCollectExportedDeclarationV2(
	declaration ast.Decl,
	types, aliases, constants, variables map[string]bool,
	fields, interfaceMethods map[string]string,
) {
	general, ok := declaration.(*ast.GenDecl)
	if !ok {
		return
	}
	for _, specification := range general.Specs {
		switch value := specification.(type) {
		case *ast.TypeSpec:
			if !ast.IsExported(value.Name.Name) {
				continue
			}
			types[value.Name.Name] = true
			if value.Assign.IsValid() {
				aliases[value.Name.Name] = true
			}
			switch shape := value.Type.(type) {
			case *ast.StructType:
				for _, field := range shape.Fields.List {
					if len(field.Names) == 0 {
						fields[value.Name.Name+".<embedded>"] = workflowAuthorityPGTypeV2(field.Type)
					}
					for _, name := range field.Names {
						if ast.IsExported(name.Name) {
							fields[value.Name.Name+"."+name.Name] = workflowAuthorityPGTypeV2(field.Type)
						}
					}
				}
			case *ast.InterfaceType:
				for _, method := range shape.Methods.List {
					if len(method.Names) == 0 {
						interfaceMethods[value.Name.Name+".<embedded>"] = workflowAuthorityPGTypeV2(method.Type)
					}
					for _, name := range method.Names {
						if ast.IsExported(name.Name) {
							interfaceMethods[value.Name.Name+"."+name.Name] = workflowAuthorityPGTypeV2(method.Type)
						}
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range value.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				if general.Tok == token.CONST {
					constants[name.Name] = true
				} else if general.Tok == token.VAR {
					variables[name.Name] = true
				}
			}
		}
	}
}

func workflowAuthorityPGReceiverV2(function *ast.FuncDecl) string {
	if function.Recv == nil || len(function.Recv.List) != 1 {
		return ""
	}
	expression := function.Recv.List[0].Type
	if pointer, ok := expression.(*ast.StarExpr); ok {
		expression = pointer.X
	}
	identifier, _ := expression.(*ast.Ident)
	if identifier == nil {
		return ""
	}
	return identifier.Name
}

func workflowAuthorityPGFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(workflowAuthorityPGFieldTypesV2(function.Params), ",") + ")" +
		workflowAuthorityPGResultsV2(function.Results)
}

func workflowAuthorityPGResultsV2(results *ast.FieldList) string {
	values := workflowAuthorityPGFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func workflowAuthorityPGFieldTypesV2(fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	values := []string{}
	for _, field := range fields.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for index := 0; index < count; index++ {
			values = append(values, workflowAuthorityPGTypeV2(field.Type))
		}
	}
	return values
}

func workflowAuthorityPGTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return workflowAuthorityPGTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + workflowAuthorityPGTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + workflowAuthorityPGTypeV2(value.Elt)
	case *ast.FuncType:
		return workflowAuthorityPGFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + workflowAuthorityPGTypeV2(value.Elt)
	default:
		return "<unsupported>"
	}
}

func workflowAuthorityPGAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("workflow authority PostgreSQL exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("workflow authority PostgreSQL exported %s missing %s: %v", label, name, got)
		}
	}
}

func workflowAuthorityPGAssertExactStringsV2(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("workflow authority PostgreSQL exported %s drifted: %v", label, got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Fatalf("workflow authority PostgreSQL exported %s %s=%q want=%q", label, name, got[name], value)
		}
	}
}

func workflowAuthorityCallsV2(set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := workflowAuthorityRenderExpressionV2(set, call.Fun)
		calls[name]++
		if positions[name] == token.NoPos {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func workflowAuthorityRequireSQLLiteralV2(
	t *testing.T,
	set *token.FileSet,
	function *ast.FuncDecl,
	callName string,
	argument int,
	want string,
) {
	t.Helper()
	count := 0
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || workflowAuthorityRenderExpressionV2(set, call.Fun) != callName {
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

func workflowAuthorityAssertNoProductionConsumersV2(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowedCandidate := filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblypgv2")
	forbidden := []byte(workflowAuthorityImportPathV2)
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
		if filepath.Dir(path) == directory || filepath.Dir(path) == allowedCandidate || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, forbidden) {
			t.Fatalf("workflow authority PostgreSQL candidate has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func workflowAuthorityRenderExpressionV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return workflowAuthorityRenderExpressionV2(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return workflowAuthorityRenderExpressionV2(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func workflowAuthorityPackageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("workflow authority PostgreSQL caller unavailable")
	}
	return filepath.Dir(file)
}
