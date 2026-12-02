package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

const dispatchExportedSurfaceSHA256V2 = "c43292d84ca584094183951b49968c99eaaedfc17ff932a7122c3de3a5663845"

// TestDispatchExportedSurfaceIsExactV2 freezes every exported declaration,
// including methods on unexported receivers. The existing contract separately
// proves one-shot call order; this gate prevents a second constructor, raw
// client accessor, endpoint authority carrier, or observation shortcut from
// being added under an otherwise valid Dispatch implementation.
func TestDispatchExportedSurfaceIsExactV2(t *testing.T) {
	entries := dispatchExportedSurfaceV2(t)
	raw := []byte(strings.Join(entries, "\n"))
	digest := sha256.Sum256(raw)
	got := hex.EncodeToString(digest[:])
	if got != dispatchExportedSurfaceSHA256V2 {
		t.Fatalf("dispatch exported surface drifted: got sha256=%s want=%s\n%s",
			got, dispatchExportedSurfaceSHA256V2, raw)
	}
}

func dispatchExportedSurfaceV2(t *testing.T) []string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("dispatch surface caller unavailable")
	}
	directory := filepath.Dir(current)
	fileSet := token.NewFileSet()
	packages, err := parser.ParseDir(fileSet, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchv2"]
	if pkg == nil {
		t.Fatal("dispatch production package missing")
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
					entry = "method " + dispatchSurfaceNodeV2(t, fileSet, value.Recv.List[0].Type) + "." + value.Name.Name
				}
				entries = append(entries, entry+" "+dispatchSurfaceNodeV2(t, fileSet, value.Type))
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(typed.Name.Name) {
							entries = append(entries, "type "+dispatchSurfaceNodeV2(t, fileSet, typed))
						}
					case *ast.ValueSpec:
						if !dispatchSurfaceHasExportedNameV2(typed) {
							continue
						}
						kind := "variable "
						if value.Tok == token.CONST {
							kind = "constant "
						}
						entries = append(entries, kind+dispatchSurfaceNodeV2(t, fileSet, typed))
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func dispatchSurfaceHasExportedNameV2(value *ast.ValueSpec) bool {
	for _, name := range value.Names {
		if ast.IsExported(name.Name) {
			return true
		}
	}
	return false
}

func dispatchSurfaceNodeV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
