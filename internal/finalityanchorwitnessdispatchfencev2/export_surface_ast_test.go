package finalityanchorwitnessdispatchfencev2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const dispatchFenceExportedSurfaceSHA256V2 = "a3d99bd5bc9e640516e6b2b913b9e2f794edb817fedd8e95f95d4aa0465dfe66"

// TestDispatchFenceExportedSurfaceIsExactV2 freezes the complete public Go
// capability surface. The call-order contract remains separate: this test
// prevents an alternate constructor, transaction method, permit accessor, or
// caller-selected authority field from appearing under an otherwise valid
// implementation.
func TestDispatchFenceExportedSurfaceIsExactV2(t *testing.T) {
	entries := dispatchFenceExportedSurfaceV2(t)
	raw := []byte(strings.Join(entries, "\n"))
	digest := sha256.Sum256(raw)
	got := hex.EncodeToString(digest[:])
	if got != dispatchFenceExportedSurfaceSHA256V2 {
		t.Fatalf("dispatch-fence exported surface drifted: got sha256=%s want=%s\n%s",
			got, dispatchFenceExportedSurfaceSHA256V2, raw)
	}
}

func dispatchFenceExportedSurfaceV2(t *testing.T) []string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("dispatch-fence surface caller unavailable")
	}
	directory := filepath.Dir(current)
	fileSet := token.NewFileSet()
	packages, err := parser.ParseDir(fileSet, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchfencev2"]
	if pkg == nil {
		t.Fatal("dispatch-fence production package missing")
	}
	entries := []string{}
	for _, file := range pkg.Files {
		for _, declaration := range file.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !ast.IsExported(value.Name.Name) {
					continue
				}
				entry := "function " + value.Name.Name
				if value.Recv != nil && len(value.Recv.List) == 1 {
					entry = "method " + dispatchFenceSurfaceTypeV2(value.Recv.List[0].Type) + "." + value.Name.Name
				}
				entries = append(entries, entry+" "+dispatchFenceSurfaceFunctionV2(value.Type))
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(typed.Name.Name) {
							entries = append(entries, dispatchFenceTypeSurfaceV2(typed)...)
						}
					case *ast.ValueSpec:
						for index, name := range typed.Names {
							if !ast.IsExported(name.Name) {
								continue
							}
							kind := "variable"
							if value.Tok == token.CONST {
								kind = "constant"
							}
							declaredType := "<inferred>"
							if typed.Type != nil {
								declaredType = dispatchFenceSurfaceTypeV2(typed.Type)
							}
							initializer := "<none>"
							if index < len(typed.Values) {
								initializer = dispatchFenceSurfaceNodeV2(t, fileSet, typed.Values[index])
							} else if len(typed.Values) == 1 {
								initializer = dispatchFenceSurfaceNodeV2(t, fileSet, typed.Values[0])
							}
							entries = append(entries, kind+" "+name.Name+" type="+declaredType+" value="+initializer)
						}
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func dispatchFenceTypeSurfaceV2(spec *ast.TypeSpec) []string {
	entries := []string{"type " + spec.Name.Name}
	if spec.Assign.IsValid() {
		entries = append(entries, "alias "+spec.Name.Name+" "+dispatchFenceSurfaceTypeV2(spec.Type))
	}
	switch value := spec.Type.(type) {
	case *ast.StructType:
		entries = append(entries, "struct "+spec.Name.Name)
		for _, field := range value.Fields.List {
			if len(field.Names) == 0 {
				entries = append(entries, "embedded "+spec.Name.Name+" "+dispatchFenceSurfaceTypeV2(field.Type))
				continue
			}
			for _, name := range field.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				entry := "field " + spec.Name.Name + "." + name.Name + " " + dispatchFenceSurfaceTypeV2(field.Type)
				if field.Tag != nil {
					entry += " tag=" + field.Tag.Value
				}
				entries = append(entries, entry)
			}
		}
	case *ast.InterfaceType:
		entries = append(entries, "interface-type "+spec.Name.Name)
		for _, method := range value.Methods.List {
			if len(method.Names) == 0 {
				entries = append(entries, "interface-embedded "+spec.Name.Name+" "+dispatchFenceSurfaceTypeV2(method.Type))
				continue
			}
			for _, name := range method.Names {
				entries = append(entries, "interface "+spec.Name.Name+"."+name.Name+" "+dispatchFenceSurfaceTypeV2(method.Type))
			}
		}
	default:
		entries = append(entries, "underlying "+spec.Name.Name+" "+dispatchFenceSurfaceTypeV2(spec.Type))
	}
	return entries
}

func dispatchFenceSurfaceFunctionV2(function *ast.FuncType) string {
	return "func(" + strings.Join(dispatchFenceSurfaceFieldTypesV2(function.Params), ",") + ")" +
		dispatchFenceSurfaceResultsV2(function.Results)
}

func dispatchFenceSurfaceResultsV2(results *ast.FieldList) string {
	values := dispatchFenceSurfaceFieldTypesV2(results)
	if len(values) == 0 {
		return ""
	}
	if len(values) == 1 {
		return values[0]
	}
	return "(" + strings.Join(values, ",") + ")"
}

func dispatchFenceSurfaceFieldTypesV2(fields *ast.FieldList) []string {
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
			values = append(values, dispatchFenceSurfaceTypeV2(field.Type))
		}
	}
	return values
}

func dispatchFenceSurfaceTypeV2(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.BasicLit:
		return value.Value
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return dispatchFenceSurfaceTypeV2(value.X) + "." + value.Sel.Name
	case *ast.StarExpr:
		return "*" + dispatchFenceSurfaceTypeV2(value.X)
	case *ast.ParenExpr:
		return dispatchFenceSurfaceTypeV2(value.X)
	case *ast.ArrayType:
		if value.Len == nil {
			return "[]" + dispatchFenceSurfaceTypeV2(value.Elt)
		}
		return "[" + dispatchFenceSurfaceTypeV2(value.Len) + "]" + dispatchFenceSurfaceTypeV2(value.Elt)
	case *ast.MapType:
		return "map[" + dispatchFenceSurfaceTypeV2(value.Key) + "]" + dispatchFenceSurfaceTypeV2(value.Value)
	case *ast.FuncType:
		return dispatchFenceSurfaceFunctionV2(value)
	case *ast.Ellipsis:
		return "..." + dispatchFenceSurfaceTypeV2(value.Elt)
	case *ast.IndexExpr:
		return dispatchFenceSurfaceTypeV2(value.X) + "[" + dispatchFenceSurfaceTypeV2(value.Index) + "]"
	case *ast.IndexListExpr:
		arguments := make([]string, 0, len(value.Indices))
		for _, argument := range value.Indices {
			arguments = append(arguments, dispatchFenceSurfaceTypeV2(argument))
		}
		return dispatchFenceSurfaceTypeV2(value.X) + "[" + strings.Join(arguments, ",") + "]"
	case *ast.ChanType:
		prefix := "chan "
		if value.Dir == ast.SEND {
			prefix = "chan<- "
		} else if value.Dir == ast.RECV {
			prefix = "<-chan "
		}
		return prefix + dispatchFenceSurfaceTypeV2(value.Value)
	default:
		panic(fmt.Sprintf("unsupported dispatch-fence surface type %T", expression))
	}
}

func dispatchFenceSurfaceNodeV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
