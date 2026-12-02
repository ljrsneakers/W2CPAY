package finalityanchorwitnessrestorecontrollerpgv2

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRestoreControllerPGExportedSurfaceIsExactV2(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("restore-controller PostgreSQL caller unavailable")
	}
	packages, err := parser.ParseDir(token.NewFileSet(), filepath.Dir(current), func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessrestorecontrollerpgv2"]
	if pkg == nil {
		t.Fatal("restore-controller PostgreSQL production package missing")
	}

	functions := map[string]string{}
	methods := map[string]string{}
	types := map[string]bool{}
	aliases := map[string]bool{}
	constants := map[string]bool{}
	variables := map[string]bool{}
	fields := map[string]string{}
	fieldTags := map[string]string{}
	interfaceMethods := map[string]string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				signature := restoreControllerExportFunctionTypeV2(value.Type)
				if value.Recv == nil {
					functions[value.Name.Name] = signature
					continue
				}
				receiver := restoreControllerExportReceiverV2(value)
				if ast.IsExported(receiver) {
					methods[receiver+"."+value.Name.Name] = signature
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typed.Name.Name) {
							continue
						}
						types[typed.Name.Name] = true
						if typed.Assign.IsValid() {
							aliases[typed.Name.Name] = true
						}
						switch shape := typed.Type.(type) {
						case *ast.StructType:
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									fields[typed.Name.Name+".<embedded>"] = restoreControllerExportTypeV2(field.Type)
								}
								for _, name := range field.Names {
									if !ast.IsExported(name.Name) {
										continue
									}
									key := typed.Name.Name + "." + name.Name
									fields[key] = restoreControllerExportTypeV2(field.Type)
									if field.Tag != nil {
										fieldTags[key] = field.Tag.Value
									}
								}
							}
						case *ast.InterfaceType:
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									interfaceMethods[typed.Name.Name+".<embedded>"] = restoreControllerExportTypeV2(method.Type)
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										interfaceMethods[typed.Name.Name+"."+name.Name] = restoreControllerExportTypeV2(method.Type)
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, name := range typed.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							if value.Tok == token.CONST {
								constants[name.Name] = true
							} else if value.Tok == token.VAR {
								variables[name.Name] = true
							}
						}
					}
				}
			}
		}
	}

	restoreControllerExportAssertStringsV2(t, "functions", functions, map[string]string{
		"New":             "func(*pgxpool.Pool,ConfigV2)(*StoreV2,error)",
		"NewKeyRotatorV2": "func(*pgxpool.Pool,ConfigV2)(*KeyRotatorV2,error)",
	})
	restoreControllerExportAssertStringsV2(t, "methods", methods, map[string]string{
		"StoreV2.WithCurrentControllerAuthorityV2": "func(context.Context,finalityanchorwitnessrestorev2.ControllerVerificationSelectorV2,func(finalityanchorwitnessrestorev2.LockedControllerAuthorityV2)(finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2,error))(finalityanchorwitnessrestorev2.VerifiedControllerAttestationV2,error)",
		"StoreV2.ResolveControllerVerificationV2":  "func(context.Context,finalityanchorwitnessrestorev2.ControllerVerificationSelectorV2)(finalityanchorwitnessrestorev2.ControllerResolutionRowV2,error)",
		"KeyRotatorV2.RotateV2":                    "func(context.Context,ControllerKeyRotationV2)(ControllerKeyRotationOutcomeV2,error)",
	})
	restoreControllerExportAssertNamesV2(t, "types", types, []string{
		"ConfigV2", "ControllerKeyRotationV2", "ControllerKeyRotationOutcomeV2", "KeyRotatorV2", "StoreV2",
	})
	restoreControllerExportAssertNamesV2(t, "aliases", aliases, nil)
	restoreControllerExportAssertNamesV2(t, "constants", constants, nil)
	restoreControllerExportAssertNamesV2(t, "variables", variables, nil)
	restoreControllerExportAssertStringsV2(t, "fields", fields, map[string]string{
		"ConfigV2.DeploymentRootID": "string", "ConfigV2.PrincipalID": "string",
		"ControllerKeyRotationV2.ExpectedGeneration":      "uint64",
		"ControllerKeyRotationV2.ExpectedKeyID":           "string",
		"ControllerKeyRotationV2.ExpectedPublicKey":       "ed25519.PublicKey",
		"ControllerKeyRotationV2.NewGeneration":           "uint64",
		"ControllerKeyRotationV2.NewKeyID":                "string",
		"ControllerKeyRotationV2.NewPublicKey":            "ed25519.PublicKey",
		"ControllerKeyRotationOutcomeV2.DeploymentRootID": "string",
		"ControllerKeyRotationOutcomeV2.PrincipalID":      "string",
		"ControllerKeyRotationOutcomeV2.KeyGeneration":    "uint64",
		"ControllerKeyRotationOutcomeV2.ControllerKeyID":  "string",
	})
	restoreControllerExportAssertStringsV2(t, "field tags", fieldTags, nil)
	restoreControllerExportAssertStringsV2(t, "interface methods", interfaceMethods, nil)
}

func restoreControllerExportReceiverV2(function *ast.FuncDecl) string {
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

func restoreControllerExportFunctionTypeV2(function *ast.FuncType) string {
	return "func(" + strings.Join(restoreControllerExportFieldTypesV2(function.Params), ",") + ")" + restoreControllerExportResultsV2(function.Results)
}

func restoreControllerExportResultsV2(results *ast.FieldList) string {
	values := restoreControllerExportFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func restoreControllerExportFieldTypesV2(fields *ast.FieldList) []string {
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
			values = append(values, restoreControllerExportTypeV2(field.Type))
		}
	}
	return values
}

func restoreControllerExportTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return restoreControllerExportTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + restoreControllerExportTypeV2(value.X)
	case *ast.ParenExpr:
		return restoreControllerExportTypeV2(value.X)
	case *ast.ArrayType:
		return "[]" + restoreControllerExportTypeV2(value.Elt)
	case *ast.FuncType:
		return restoreControllerExportFunctionTypeV2(value)
	case *ast.Ellipsis:
		return "..." + restoreControllerExportTypeV2(value.Elt)
	default:
		return "<unsupported>"
	}
}

func restoreControllerExportAssertNamesV2(t *testing.T, label string, got map[string]bool, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("restore-controller PostgreSQL exported %s drifted: %v", label, got)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("restore-controller PostgreSQL exported %s missing %s: %v", label, name, got)
		}
	}
}

func restoreControllerExportAssertStringsV2(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("restore-controller PostgreSQL exported %s drifted: %v", label, got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Fatalf("restore-controller PostgreSQL exported %s %s=%q want=%q", label, name, got[name], value)
		}
	}
}
