package finalityanchorwitnessdispatchpgv2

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

const dispatchPGExportedSurfaceSHA256V2 = "4ec3d275576bd7618eb85369a323aa8984727ff9f1894f03ca63c626b0944990"

// TestDispatchPGExportedSurfaceIsExactV2 freezes every exported declaration,
// including exported methods on unexported database adapters. Call-order and
// SQL ABI tests remain separate; this gate prevents an alternate pool/tx
// accessor, signer acquisition route, or mutable credential capability.
func TestDispatchPGExportedSurfaceIsExactV2(t *testing.T) {
	entries := dispatchPGExportedSurfaceV2(t)
	raw := []byte(strings.Join(entries, "\n"))
	digest := sha256.Sum256(raw)
	got := hex.EncodeToString(digest[:])
	if got != dispatchPGExportedSurfaceSHA256V2 {
		t.Fatalf("dispatch PG exported surface drifted: got sha256=%s want=%s\n%s",
			got, dispatchPGExportedSurfaceSHA256V2, raw)
	}
}

func dispatchPGExportedSurfaceV2(t *testing.T) []string {
	t.Helper()
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("dispatch PG surface caller unavailable")
	}
	directory := filepath.Dir(current)
	fileSet := token.NewFileSet()
	packages, err := parser.ParseDir(fileSet, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessdispatchpgv2"]
	if pkg == nil {
		t.Fatal("dispatch PG production package missing")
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
					entry = "method " + dispatchPGSurfaceNodeV2(t, fileSet, value.Recv.List[0].Type) + "." + value.Name.Name
				}
				entries = append(entries, entry+" "+dispatchPGSurfaceNodeV2(t, fileSet, value.Type))
			case *ast.GenDecl:
				for _, specification := range value.Specs {
					switch typed := specification.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(typed.Name.Name) {
							entries = append(entries, "type "+dispatchPGSurfaceNodeV2(t, fileSet, typed))
						}
					case *ast.ValueSpec:
						if !dispatchPGSurfaceHasExportedNameV2(typed) {
							continue
						}
						kind := "variable "
						if value.Tok == token.CONST {
							kind = "constant "
						}
						entries = append(entries, kind+dispatchPGSurfaceNodeV2(t, fileSet, typed))
					}
				}
			}
		}
	}
	sort.Strings(entries)
	return entries
}

func dispatchPGSurfaceHasExportedNameV2(value *ast.ValueSpec) bool {
	for _, name := range value.Names {
		if ast.IsExported(name.Name) {
			return true
		}
	}
	return false
}

func dispatchPGSurfaceNodeV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
