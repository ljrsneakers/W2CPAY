package finalityanchorwitnesspromotionv3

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

const promotionCoreImportPathV3 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"

func TestPromotionCoreImportsCallGraphAndConsumersRemainFrozenV3(t *testing.T) {
	directory := promotionCorePackageDirectoryV3(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesspromotionv3"]
	if pkg == nil {
		t.Fatal("promotion core production package missing")
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto": true, "crypto/ed25519": true,
		"crypto/rand": true, "crypto/sha256": true, "crypto/subtle": true,
		"encoding/base64": true, "encoding/hex": true, "encoding/json": true,
		"errors": true, "fmt": true, "io": true, "regexp": true,
		"sync": true, "time": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2": true,
	}
	var advance, resolve *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("promotion core production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch function.Name.Name {
			case "AdvanceV3":
				advance = function
			case "ResolveExactV3":
				resolve = function
			}
		}
	}
	if advance == nil || resolve == nil {
		t.Fatal("promotion core authority methods missing")
	}

	promotionCoreAssertAdvanceV3(t, set, advance)
	promotionCoreAssertResolveV3(t, set, resolve)
	promotionCoreAssertConsumersV3(t, directory)
}

func promotionCoreAssertAdvanceV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := promotionCoreCallsV3(t, set, function)
	for name, want := range map[string]int{
		"request.FieldsV3":                          1,
		"newCallbackGateV3":                         1,
		"e.store.WithAdvanceTransactionV3":          1,
		"gate.invokeV3":                             1,
		"tx.LoadCurrentAdvanceAuthorityForUpdateV3": 1,
		"authority.FieldsV3":                        1,
		"e.signers.AcquireWitnessSignerV3":          1,
		"lease.SignerV3":                            1,
		"signer.Sign":                               1,
		"tx.PersistAdvanceReceiptV3":                1,
		"lease.ReleaseV3":                           2,
		"gate.closeV3":                              1,
		"gate.waitV3":                               1,
		"gate.snapshotV3":                           1,
		"receipt.FieldsV3":                          1,
	} {
		if calls[name] != want {
			t.Fatalf("promotion AdvanceV3 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	ordered := []string{
		"request.FieldsV3", "newCallbackGateV3", "e.store.WithAdvanceTransactionV3",
		"gate.invokeV3", "tx.LoadCurrentAdvanceAuthorityForUpdateV3", "authority.FieldsV3",
		"e.signers.AcquireWitnessSignerV3", "lease.SignerV3", "signer.Sign",
		"tx.PersistAdvanceReceiptV3", "gate.closeV3", "gate.waitV3", "gate.snapshotV3",
		"receipt.FieldsV3",
	}
	promotionCoreAssertOrderV3(t, positions, ordered)
}

func promotionCoreAssertResolveV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := promotionCoreCallsV3(t, set, function)
	for name, want := range map[string]int{
		"request.FieldsV3":               1,
		"r.store.ResolveAdvanceV3":       1,
		"ParseCanonicalAdvanceReceiptV3": 1,
		"VerifyAdvanceReceiptV3":         1,
	} {
		if calls[name] != want {
			t.Fatalf("promotion ResolveExactV3 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	promotionCoreAssertOrderV3(t, positions, []string{
		"request.FieldsV3", "r.store.ResolveAdvanceV3", "ParseCanonicalAdvanceReceiptV3", "VerifyAdvanceReceiptV3",
	})
}

func promotionCoreCallsV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := promotionCoreRenderExpressionV3(set, value.Fun)
			calls[name]++
			if positions[name] == token.NoPos {
				positions[name] = value.Pos()
			}
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("promotion core authority %s retries or spawns: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func promotionCoreAssertOrderV3(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("promotion core call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func promotionCoreAssertConsumersV3(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowed := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnessclientv2"):          true,
		filepath.Join(repository, "internal", "finalityanchorwitnesshttpv2"):            true,
		filepath.Join(repository, "internal", "finalityanchorwitnesspromotionenablev3"): true,
		filepath.Join(repository, "internal", "finalityanchorwitnesspromotionpgv3"):     true,
		filepath.Join(repository, "internal", "finalityanchorwitnessstartupgatev3"):     true,
	}
	forbidden := []byte(promotionCoreImportPathV3)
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
		if bytes.Contains(raw, forbidden) && !allowed[filepath.Dir(path)] {
			t.Fatalf("promotion core has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func promotionCoreRenderExpressionV3(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return promotionCoreRenderExpressionV3(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return promotionCoreRenderExpressionV3(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func promotionCorePackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("promotion core caller unavailable")
	}
	return filepath.Dir(file)
}
