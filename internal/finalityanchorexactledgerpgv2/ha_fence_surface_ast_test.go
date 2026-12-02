package finalityanchorexactledgerpgv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func TestHAFenceExactLedgerPGDeltaSurfaceIsExactV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("exact-ledger HA fence caller unavailable")
	}
	path := filepath.Join(filepath.Dir(current), "fenced_v3.go")
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, declaration := range file.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if !ast.IsExported(value.Name.Name) {
				continue
			}
			signature := exactLedgerHAFenceFunctionTypeV3(value.Type)
			if value.Recv == nil {
				got = append(got, "function "+value.Name.Name+" "+signature)
				continue
			}
			receiver := exactLedgerHAFenceReceiverV3(value)
			if receiver != "" {
				got = append(got, "method "+receiver+"."+value.Name.Name+" "+signature)
			}
		case *ast.GenDecl:
			for _, specification := range value.Specs {
				typed, ok := specification.(*ast.TypeSpec)
				if !ok || !ast.IsExported(typed.Name.Name) {
					continue
				}
				got = append(got, "type "+typed.Name.Name)
				shape, ok := typed.Type.(*ast.StructType)
				if !ok {
					got = append(got, "non-struct "+typed.Name.Name)
					continue
				}
				got = append(got, "struct "+typed.Name.Name)
				for _, field := range shape.Fields.List {
					for _, name := range field.Names {
						if ast.IsExported(name.Name) {
							got = append(got, "field "+typed.Name.Name+"."+name.Name+" "+exactLedgerHAFenceTypeV3(field.Type))
						}
					}
				}
			}
		}
	}
	want := []string{
		"function NewFencedStoreV3 func(*pgxpool.Pool,ConfigV2,FenceExpectationV3)(*FencedStoreV3,error)",
		"method FencedStoreV3.WithLinearizableKeyTransaction func(context.Context,finalityanchorexactledgerv2.KeyV2,func(finalityanchorexactledgerv2.TransactionV2)error)error",
		"type FenceExpectationV3", "struct FenceExpectationV3",
		"field FenceExpectationV3.DeploymentRootID string",
		"field FenceExpectationV3.ClusterEpoch uint64",
		"field FenceExpectationV3.AuthorizationGeneration uint64",
		"field FenceExpectationV3.Operation string",
		"field FenceExpectationV3.MutationRequestSHA256 string",
		"type FencedStoreV3", "struct FencedStoreV3",
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("exact-ledger HA fence delta surface drifted\ngot:\n%s\nwant:\n%s",
			strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	wantSQL := `".begin_fenced_key_v3($1, $2, $3, $4, $5, $6, $7, $8)"`
	if strings.Count(text, "const beginFencedKeySQLV3") != 1 || strings.Count(text, wantSQL) != 1 || strings.Contains(text, "$9") {
		t.Fatal("exact-ledger HA fence SQL prelude ABI drifted")
	}
}

func exactLedgerHAFenceReceiverV3(function *ast.FuncDecl) string {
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

func exactLedgerHAFenceFunctionTypeV3(function *ast.FuncType) string {
	return "func(" + strings.Join(exactLedgerHAFenceFieldTypesV3(function.Params), ",") + ")" + exactLedgerHAFenceResultsV3(function.Results)
}

func exactLedgerHAFenceResultsV3(results *ast.FieldList) string {
	values := exactLedgerHAFenceFieldTypesV3(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func exactLedgerHAFenceFieldTypesV3(fields *ast.FieldList) []string {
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
			values = append(values, exactLedgerHAFenceTypeV3(field.Type))
		}
	}
	return values
}

func exactLedgerHAFenceTypeV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return exactLedgerHAFenceTypeV3(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + exactLedgerHAFenceTypeV3(value.X)
	case *ast.ArrayType:
		return "[]" + exactLedgerHAFenceTypeV3(value.Elt)
	case *ast.FuncType:
		return exactLedgerHAFenceFunctionTypeV3(value)
	case *ast.ParenExpr:
		return exactLedgerHAFenceTypeV3(value.X)
	default:
		return "<unsupported>"
	}
}
