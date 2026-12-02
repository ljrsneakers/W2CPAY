package finalityanchorwitnessclientv2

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

const witnessClientExportedSurfaceSHA256V2 = "7e377169368458a34bff13211447aad31ad7252b7600f3b4bb6e0e5381fc68bb"

// TestWitnessClientExportedSurfaceIsExactV2 freezes every exported declaration,
// including methods on unexported failure receivers. One-shot mutation and
// production import isolation remain separate AST contracts; this gate blocks
// alternate clients, raw transport accessors, and widened caller authority.
func TestWitnessClientExportedSurfaceIsExactV2(t *testing.T) {
	entries := witnessClientExportedSurfaceV2(t)
	raw := []byte(strings.Join(entries, "\n"))
	digest := sha256.Sum256(raw)
	got := hex.EncodeToString(digest[:])
	if got != witnessClientExportedSurfaceSHA256V2 {
		t.Fatalf("Witness client exported surface drifted: got sha256=%s want=%s\n%s",
			got, witnessClientExportedSurfaceSHA256V2, raw)
	}
}

func witnessClientExportedSurfaceV2(t *testing.T) []string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("Witness client surface caller unavailable")
	}
	directory := filepath.Dir(current)
	fileSet := token.NewFileSet()
	packages, err := parser.ParseDir(fileSet, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessclientv2"]
	if pkg == nil {
		t.Fatal("Witness client production package missing")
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
					entry = "method " + witnessClientSurfaceNodeV2(t, fileSet, value.Recv.List[0].Type) + "." + value.Name.Name
				}
				entries = append(entries, entry+" "+witnessClientSurfaceNodeV2(t, fileSet, value.Type))
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(typed.Name.Name) {
							entries = append(entries, "type "+witnessClientSurfaceNodeV2(t, fileSet, typed))
						}
					case *ast.ValueSpec:
						if !witnessClientSurfaceHasExportedNameV2(typed) {
							continue
						}
						kind := "variable "
						if value.Tok == token.CONST {
							kind = "constant "
						}
						entries = append(entries, kind+witnessClientSurfaceNodeV2(t, fileSet, typed))
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func witnessClientSurfaceHasExportedNameV2(value *ast.ValueSpec) bool {
	for _, name := range value.Names {
		if ast.IsExported(name.Name) {
			return true
		}
	}
	return false
}

func witnessClientSurfaceNodeV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
