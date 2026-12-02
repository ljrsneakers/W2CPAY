package finalityanchorwitnessadmissionpgv2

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

const admissionPGImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionpgv2"

func TestAdmissionPGV2PublicSurfaceCallGraphAndIsolationV2(t *testing.T) {
	directory := admissionPGPackageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessadmissionpgv2"]
	if pkg == nil {
		t.Fatal("admission PostgreSQL production package missing")
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto/sha256": true,
		"crypto/subtle": true, "encoding/hex": true, "errors": true,
		"io": true, "math": true, "net": true, "regexp": true,
		"strings": true, "time": true,
		"github.com/jackc/pgx/v5":                                                    true,
		"github.com/jackc/pgx/v5/pgconn":                                             true,
		"github.com/jackc/pgx/v5/pgxpool":                                            true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2":      true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2":      true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2":    true,
	}
	exportedFunctions := map[string]bool{}
	exportedMethods := map[string]bool{}
	exportedTypes := map[string]bool{}
	exportedAliases := map[string]bool{}
	exportedConstants := map[string]bool{}
	exportedVariables := map[string]bool{}
	exportedFields := map[string]bool{}
	exportedInterfaceMethods := map[string]bool{}
	authorityMethods := map[string]bool{
		"WithLinearizableAdmissionTransaction":  true,
		"WithLinearizableConsumptionResolution": true,
		"ResolveConsumption":                    true,
		"LoadExistingIntentAndEffectForUpdate":  true,
		"LoadExactConsumptionForUpdate":         true,
		"LoadResolveOnlyIntentForUpdate":        true,
		"LoadProtectedPolicyForAdmission":       true,
		"LoadCurrentStateForUpdate":             true,
		"ProtectedNow":                          true,
		"ConsumeVerified":                       true,
	}
	var authority *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("admission PostgreSQL production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				admissionPGCollectExportedDeclarationV2(
					declaration, exportedTypes, exportedAliases, exportedConstants, exportedVariables,
					exportedFields, exportedInterfaceMethods,
				)
				continue
			}
			if function.Recv == nil && ast.IsExported(function.Name.Name) {
				exportedFunctions[function.Name.Name] = true
			}
			if receiver := admissionPGReceiverNameV2(function); receiver != "" &&
				ast.IsExported(receiver) && ast.IsExported(function.Name.Name) {
				exportedMethods[receiver+"."+function.Name.Name] = true
			}
			if function.Name.Name == "WithLinearizableAdmissionTransaction" {
				authority = function
			}
			if function.Body != nil && authorityMethods[function.Name.Name] {
				ast.Inspect(function.Body, func(node ast.Node) bool {
					switch value := node.(type) {
					case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
						t.Fatalf("admission PostgreSQL production function %s retries or spawns: %T", function.Name.Name, value)
					}
					return true
				})
			}
		}
	}
	if len(exportedFunctions) != 1 || !exportedFunctions["New"] {
		t.Fatalf("admission PostgreSQL exported functions=%v", exportedFunctions)
	}
	if authority == nil {
		t.Fatal("admission PostgreSQL authority method missing")
	}
	admissionPGAssertExactNamesV2(t, "methods", exportedMethods, []string{
		"StoreV2.ResolveConsumption", "StoreV2.WithLinearizableAdmissionTransaction",
		"StoreV2.WithLinearizableConsumptionResolution",
	})
	admissionPGAssertExactNamesV2(t, "types", exportedTypes, []string{"ConfigV2", "StoreV2"})
	admissionPGAssertExactNamesV2(t, "aliases", exportedAliases, nil)
	admissionPGAssertExactNamesV2(t, "constants", exportedConstants, []string{"CandidateSchemaV2", "ModeAdmissionV2"})
	admissionPGAssertExactNamesV2(t, "variables", exportedVariables, []string{
		"ErrInvalidConfigurationV2", "ErrCallOrderV2",
	})
	admissionPGAssertExactNamesV2(t, "fields", exportedFields, []string{"ConfigV2.PrincipalID", "ConfigV2.Mode"})
	admissionPGAssertExactNamesV2(t, "interface methods", exportedInterfaceMethods, nil)
	admissionPGAssertExportedSignaturesV2(t, pkg)

	calls, positions := admissionPGCallsV2(set, authority)
	for name, want := range map[string]int{
		"handle.IntentIDV2":     1,
		"key.FieldsV2":          1,
		"store.starter.BeginTx": 1,
		"dbtx.QueryRow":         1,
		"fn":                    1,
		"dbtx.Rollback":         2,
		"dbtx.Commit":           1,
	} {
		if calls[name] != want {
			t.Fatalf("admission PostgreSQL call count %s=%d want=%d", name, calls[name], want)
		}
	}
	ordered := []string{"handle.IntentIDV2", "key.FieldsV2", "store.starter.BeginTx", "dbtx.QueryRow", "fn", "dbtx.Commit"}
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("admission PostgreSQL call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
	admissionPGAssertNoProductionConsumersV2(t, directory)
}

func admissionPGAssertExportedSignaturesV2(t *testing.T, pkg *ast.Package) {
	t.Helper()
	got := map[string]string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				key := value.Name.Name
				if receiver := admissionPGReceiverNameV2(value); receiver != "" {
					if !ast.IsExported(receiver) {
						continue
					}
					key = receiver + "." + key
				}
				got[key] = admissionPGRenderFunctionTypeV2(value.Type)
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					typeSpec, ok := specification.(*ast.TypeSpec)
					if !ok || !ast.IsExported(typeSpec.Name.Name) {
						continue
					}
					structure, ok := typeSpec.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, field := range structure.Fields.List {
						for _, name := range field.Names {
							if ast.IsExported(name.Name) {
								got[typeSpec.Name.Name+"."+name.Name] = admissionPGRenderTypeV2(field.Type)
							}
						}
					}
				}
			}
		}
	}
	want := map[string]string{
		"New":                        "func(*pgxpool.Pool,ConfigV2)(*StoreV2,error)",
		"StoreV2.ResolveConsumption": "func(context.Context,finalityanchorwitnessadmissionv2.IntentHandleV2,finalityanchorwitnessadmissionv2.ExpectedConsumptionV2)finalityanchorwitnessadmissionv2.ConsumptionResolutionV2",
		"StoreV2.WithLinearizableAdmissionTransaction":  "func(context.Context,finalityanchorwitnessadmissionv2.IntentHandleV2,finalityanchorexactledgerv2.KeyV2,func(finalityanchorwitnessadmissionv2.TransactionV2)error)error",
		"StoreV2.WithLinearizableConsumptionResolution": "func(context.Context,finalityanchorwitnessadmissionv2.IntentHandleV2,finalityanchorexactledgerv2.KeyV2,func(finalityanchorwitnessadmissionv2.ConsumptionResolutionTransactionV2)error)error",
		"ConfigV2.PrincipalID":                          "string",
		"ConfigV2.Mode":                                 "string",
	}
	if len(got) != len(want) {
		t.Fatalf("admission PostgreSQL exported signatures drifted: %v", got)
	}
	for name, signature := range want {
		if got[name] != signature {
			t.Fatalf("admission PostgreSQL exported signature %s=%q want=%q", name, got[name], signature)
		}
	}
}

func admissionPGRenderFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(admissionPGRenderFieldTypesV2(function.Params), ",") + ")" +
		admissionPGRenderResultsV2(function.Results)
}

func admissionPGRenderResultsV2(results *ast.FieldList) string {
	values := admissionPGRenderFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func admissionPGRenderFieldTypesV2(fields *ast.FieldList) []string {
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
			values = append(values, admissionPGRenderTypeV2(field.Type))
		}
	}
	return values
}

func admissionPGRenderTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return admissionPGRenderTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + admissionPGRenderTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + admissionPGRenderTypeV2(value.Elt)
	case *ast.FuncType:
		return admissionPGRenderFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + admissionPGRenderTypeV2(value.Elt)
	default:
		return "<unsupported>"
	}
}

func admissionPGCollectExportedDeclarationV2(
	declaration ast.Decl,
	types, aliases, constants, variables, fields, interfaceMethods map[string]bool,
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
			admissionPGCollectExportedTypeSurfaceV2(value.Name.Name, value.Type, fields, interfaceMethods)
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

func admissionPGCollectExportedTypeSurfaceV2(
	typeName string,
	expression ast.Expr,
	fields, interfaceMethods map[string]bool,
) {
	switch value := expression.(type) {
	case *ast.StructType:
		for _, field := range value.Fields.List {
			if len(field.Names) == 0 {
				fields[typeName+".<embedded>"] = true
			}
			for _, name := range field.Names {
				if ast.IsExported(name.Name) {
					fields[typeName+"."+name.Name] = true
				}
			}
		}
	case *ast.InterfaceType:
		for _, method := range value.Methods.List {
			if len(method.Names) == 0 {
				interfaceMethods[typeName+".<embedded>"] = true
			}
			for _, name := range method.Names {
				if ast.IsExported(name.Name) {
					interfaceMethods[typeName+"."+name.Name] = true
				}
			}
		}
	}
}

func admissionPGAssertExactNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("admission PostgreSQL exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("admission PostgreSQL exported %s missing %s: %v", label, name, got)
		}
	}
}

func TestAdmissionPGV2SQLABIIsExactV2(t *testing.T) {
	if beginAdmissionSQLV2 != "select w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2($1,$2,$3,$4,$5)" {
		t.Fatalf("begin admission SQL drifted: %s", beginAdmissionSQLV2)
	}
	if loadSnapshotSQLV2 != "select durable_intent_sha256,intent_id,effect_id,principal_id,state_namespace,"+
		"operation,idempotency_key,canonical_intent_raw,canonical_request_raw,mutation_request_sha256,"+
		"observed_record_raw,observed_record_sha256,endpoint_manifest_sha256,endpoint_policy_sha256,policy_revision,"+
		"principal_binding_sha256,authorization_generation,minimum_anchor_trust_sequence,"+
		"minimum_state_sequence,trust_raw,trust_pin,state_raw from w2cpay_finality_anchor_witness_admission_pg_v2"+
		".load_admission_snapshot_v2($1,$2,$3,$4)" {
		t.Fatalf("load admission snapshot SQL drifted: %s", loadSnapshotSQLV2)
	}
	if protectedNowSQLV2 != "select clock_timestamp()" {
		t.Fatalf("protected clock SQL drifted: %s", protectedNowSQLV2)
	}
	if consumeVerifiedSQLV2 != "select admitted_at,outcome_sha256 from w2cpay_finality_anchor_witness_admission_pg_v2"+
		"._consume_verified_with_state_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)" {
		t.Fatalf("consume verified SQL drifted: %s", consumeVerifiedSQLV2)
	}
}

func admissionPGCallsV2(set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := admissionPGRenderExpressionV2(set, call.Fun)
		calls[name]++
		if positions[name] == token.NoPos {
			positions[name] = call.Pos()
		}
		return true
	})
	return calls, positions
}

func admissionPGReceiverNameV2(function *ast.FuncDecl) string {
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

func admissionPGAssertNoProductionConsumersV2(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowedCandidate := filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblypgv2")
	allowedExactPaid := filepath.Join(repository, "internal", "finalityanchorwitnessconsumptionassemblyexactpaidpgv1")
	forbidden := []byte(admissionPGImportPathV2)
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
		if filepath.Dir(path) == directory || filepath.Dir(path) == allowedCandidate || filepath.Dir(path) == allowedExactPaid ||
			!strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, forbidden) {
			t.Fatalf("admission PostgreSQL candidate has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func admissionPGRenderExpressionV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return admissionPGRenderExpressionV2(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return admissionPGRenderExpressionV2(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func admissionPGPackageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("admission PostgreSQL caller unavailable")
	}
	return filepath.Dir(file)
}
