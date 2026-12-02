package finalityanchorwitnesshafencev3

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

func TestHAFenceV3ExportedSurfacesAreExactV3(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("HA fence caller unavailable")
	}
	repository := filepath.Dir(filepath.Dir(filepath.Dir(current)))
	for packageName, want := range map[string][]string{
		"finalityanchorwitnesshafencev3":   haFenceCoreExportedSurfaceV3(),
		"finalityanchorwitnesshafencepgv3": haFencePGExportedSurfaceV3(),
	} {
		directory := filepath.Join(repository, "internal", packageName)
		got := haFenceExportedSurfaceV3(t, directory, packageName)
		sort.Strings(want)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s exported surface drifted\ngot:\n%s\nwant:\n%s",
				packageName, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func haFenceExportedSurfaceV3(t *testing.T, directory, packageName string) []string {
	t.Helper()
	packages, err := parser.ParseDir(token.NewFileSet(), directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages[packageName]
	if pkg == nil {
		t.Fatalf("production package missing: %s", packageName)
	}
	entries := []string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				signature := haFenceFunctionTypeV3(value.Type)
				if value.Recv == nil {
					entries = append(entries, "function "+value.Name.Name+" "+signature)
					continue
				}
				receiver := haFenceExportedReceiverV3(value)
				if receiver != "" {
					entries = append(entries, "method "+receiver+"."+value.Name.Name+" "+signature)
				}
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(typed.Name.Name) {
							continue
						}
						entries = append(entries, "type "+typed.Name.Name)
						if typed.Assign.IsValid() {
							entries = append(entries, "alias "+typed.Name.Name)
						}
						switch shape := typed.Type.(type) {
						case *ast.StructType:
							entries = append(entries, "struct "+typed.Name.Name)
							for _, field := range shape.Fields.List {
								if len(field.Names) == 0 {
									entries = append(entries, "embedded "+typed.Name.Name+" "+haFenceExportedTypeV3(field.Type))
								}
								for _, name := range field.Names {
									if !ast.IsExported(name.Name) {
										continue
									}
									entry := "field " + typed.Name.Name + "." + name.Name + " " + haFenceExportedTypeV3(field.Type)
									if field.Tag != nil {
										entry += " tag=" + field.Tag.Value
									}
									entries = append(entries, entry)
								}
							}
						case *ast.InterfaceType:
							entries = append(entries, "interface-type "+typed.Name.Name)
							for _, method := range shape.Methods.List {
								if len(method.Names) == 0 {
									entries = append(entries, "interface-embedded "+typed.Name.Name+" "+haFenceExportedTypeV3(method.Type))
								}
								for _, name := range method.Names {
									if ast.IsExported(name.Name) {
										entries = append(entries, "interface "+typed.Name.Name+"."+name.Name+" "+haFenceExportedTypeV3(method.Type))
									}
								}
							}
						case *ast.Ident:
							entries = append(entries, "underlying "+typed.Name.Name+" "+shape.Name)
						}
					case *ast.ValueSpec:
						for _, name := range typed.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							kind := "variable "
							if value.Tok == token.CONST {
								kind = "constant "
							}
							entries = append(entries, kind+name.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func haFenceExportedReceiverV3(function *ast.FuncDecl) string {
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

func haFenceFunctionTypeV3(function *ast.FuncType) string {
	return "func(" + strings.Join(haFenceFieldTypesV3(function.Params), ",") + ")" + haFenceResultsV3(function.Results)
}

func haFenceResultsV3(results *ast.FieldList) string {
	values := haFenceFieldTypesV3(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func haFenceFieldTypesV3(fields *ast.FieldList) []string {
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
			values = append(values, haFenceExportedTypeV3(field.Type))
		}
	}
	return values
}

func haFenceExportedTypeV3(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return haFenceExportedTypeV3(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + haFenceExportedTypeV3(value.X)
	case *ast.ParenExpr:
		return haFenceExportedTypeV3(value.X)
	case *ast.ArrayType:
		if value.Len == nil {
			return "[]" + haFenceExportedTypeV3(value.Elt)
		}
		return "[fixed]" + haFenceExportedTypeV3(value.Elt)
	case *ast.FuncType:
		return haFenceFunctionTypeV3(value)
	case *ast.Ellipsis:
		return "..." + haFenceExportedTypeV3(value.Elt)
	default:
		return "<unsupported>"
	}
}

func haFenceCoreExportedSurfaceV3() []string {
	return []string{
		"function NewEnvelopeV3 func(string,uint64,uint64,[]byte)(EnvelopeV3,error)",
		"function ParseCanonicalEnvelopeV3 func([]byte)(EnvelopeV3,error)",
		"method EnvelopeV3.FieldsV3 func()(EnvelopeFieldsV3,error)",
		"method EnvelopeV3.CanonicalCopyV3 func()([]byte,error)",
		"method EnvelopeV3.SHA256V3 func()(string,error)",
		"method EnvelopeV3.MutationRequestV2 func()([]byte,error)",
		"type EnvelopeFieldsV3", "struct EnvelopeFieldsV3", "type EnvelopeV3", "struct EnvelopeV3",
		"constant EnvelopeSchemaV3", "constant EnvelopeDigestDomainV3", "constant MaximumEnvelopeV3",
		"variable ErrCanonicalV3",
		"field EnvelopeFieldsV3.Schema string tag=`json:\"schema\"`",
		"field EnvelopeFieldsV3.DeploymentRootID string tag=`json:\"deployment_root_id\"`",
		"field EnvelopeFieldsV3.ClusterEpoch uint64 tag=`json:\"cluster_epoch\"`",
		"field EnvelopeFieldsV3.AuthorizationGeneration uint64 tag=`json:\"authorization_generation\"`",
		"field EnvelopeFieldsV3.MutationRequestSHA256 string tag=`json:\"mutation_request_sha256\"`",
		"field EnvelopeFieldsV3.MutationRequestBase64 string tag=`json:\"mutation_request_base64\"`",
	}
}

func haFencePGExportedSurfaceV3() []string {
	return []string{
		"function New func(*pgxpool.Pool,ConfigV3,finalityanchorexactledgerv2.ResultFactoryV2,finalityanchorexactledgerv2.ResultFactoryV2)(*ExecutorV3,error)",
		"method ExecutorV3.ExecuteFencedMutationV3 func(context.Context,string,finalityanchorwitnesshafencev3.EnvelopeV3,string,[]byte)(finalityanchorexactledgerv2.ResolveOutcomeV2,error)",
		"type ConfigV3", "struct ConfigV3", "field ConfigV3.PrincipalID string",
		"type ExecutorV3", "struct ExecutorV3",
	}
}
