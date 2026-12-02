package finalityanchorwitnessrestorev2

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

const restoreCoreImportPathV2 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"

func TestRestoreCoreImportsCallGraphAndConsumersRemainFrozenV2(t *testing.T) {
	directory := restoreCorePackageDirectoryV2(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnessrestorev2"]
	if pkg == nil {
		t.Fatal("restore core production package missing")
	}

	allowedImports := map[string]bool{
		"bytes": true, "context": true, "crypto/ed25519": true,
		"crypto/sha256": true, "crypto/subtle": true,
		"encoding/base64": true, "encoding/hex": true, "encoding/json": true,
		"errors": true, "io": true, "regexp": true, "sync": true,
	}
	var verify, resolve *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("restore core production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch function.Name.Name {
			case "VerifyAndRecordV2":
				verify = function
			case "ResolveV2":
				resolve = function
			}
		}
	}
	if verify == nil || resolve == nil {
		t.Fatal("restore core authority methods missing")
	}

	restoreCoreAssertVerifyV2(t, set, verify)
	restoreCoreAssertResolveV2(t, set, resolve)
	restoreCoreAssertConsumersV2(t, directory)
}

func restoreCoreAssertVerifyV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := restoreCoreCallsV2(t, set, function)
	for name, want := range map[string]int{
		"ControllerVerificationSelectorFromAttestationV2": 1,
		"attestation.FieldsV2":                            1,
		"newControllerCallbackGateV2":                     1,
		"v.store.WithCurrentControllerAuthorityV2":        1,
		"gate.invokeV2":                                   1,
		"VerifyControllerAttestationV2":                   1,
		"gate.closeV2":                                    1,
		"gate.waitV2":                                     1,
		"gate.snapshotV2":                                 1,
		"sameVerifiedControllerAttestationV2":             1,
	} {
		if calls[name] != want {
			t.Fatalf("restore VerifyAndRecordV2 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	restoreCoreAssertOrderV2(t, positions, []string{
		"ControllerVerificationSelectorFromAttestationV2", "attestation.FieldsV2",
		"newControllerCallbackGateV2", "v.store.WithCurrentControllerAuthorityV2",
		"gate.invokeV2", "VerifyControllerAttestationV2", "gate.closeV2",
		"gate.waitV2", "gate.snapshotV2", "sameVerifiedControllerAttestationV2",
	})
}

func restoreCoreAssertResolveV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := restoreCoreCallsV2(t, set, function)
	for name, want := range map[string]int{
		"ControllerVerificationSelectorFromAttestationV2": 1,
		"r.store.ResolveControllerVerificationV2":         1,
		"VerifyControllerAttestationV2":                   1,
		"verified.SnapshotV2":                             1,
	} {
		if calls[name] != want {
			t.Fatalf("restore ResolveV2 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	restoreCoreAssertOrderV2(t, positions, []string{
		"ControllerVerificationSelectorFromAttestationV2", "r.store.ResolveControllerVerificationV2",
		"VerifyControllerAttestationV2", "verified.SnapshotV2",
	})
}

func restoreCoreCallsV2(t *testing.T, set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := restoreCoreRenderExpressionV2(set, value.Fun)
			calls[name]++
			if positions[name] == token.NoPos {
				positions[name] = value.Pos()
			}
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("restore core authority %s retries or spawns: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func restoreCoreAssertOrderV2(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("restore core call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func restoreCoreAssertConsumersV2(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowed := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnesspromotionenablev3"):     true,
		filepath.Join(repository, "internal", "finalityanchorwitnesspromotionv3"):           true,
		filepath.Join(repository, "internal", "finalityanchorwitnessrestorecontrollerpgv2"): true,
		filepath.Join(repository, "internal", "finalityanchorwitnessstartupgatev3"):         true,
	}
	forbidden := []byte(restoreCoreImportPathV2)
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
			t.Fatalf("restore core has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	restoreCoreAssertNotProductionActivatedV2(t, repository)
}

func restoreCoreAssertNotProductionActivatedV2(t *testing.T, repository string) {
	t.Helper()
	migrationPath := filepath.Join(repository, "internal", "platform", "migration", "migration.go")
	file, err := parser.ParseFile(token.NewFileSet(), migrationPath, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	releaseMax := ""
	for _, declaration := range file.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, specification := range general.Specs {
			values, ok := specification.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for index, name := range values.Names {
				if name.Name != "ReleaseSchemaMax" || index >= len(values.Values) {
					continue
				}
				literal, ok := values.Values[index].(*ast.BasicLit)
				if !ok || literal.Kind != token.INT {
					t.Fatal("ReleaseSchemaMax is no longer a fixed integer constant")
				}
				releaseMax = literal.Value
			}
		}
	}
	if releaseMax != "54" {
		t.Fatalf("restore re-enable cannot activate at release max %q", releaseMax)
	}

	forbidden := []string{
		"w2cpay_finality_anchor_witness_restore_v2",
		"w2cpay_finality_anchor_witness_promotion_enable_pg_v3",
		"internal/finalityanchorwitnessrestorecontrollerpgv2",
		"internal/finalityanchorwitnesspromotionpgv3",
		"internal/finalityanchorwitnesspromotionenablepgv3",
		"disable_restored_runtime_v2",
		"record_reconciliation_v2",
		"enable_reconciled_runtime_v2",
		"enable_reconciled_with_promotion_v3",
		"resolve_reconciled_with_promotion_v3",
		"restore_roots",
		"restore_runtime_bindings",
		"restore_workflow_bindings",
	}
	allowedCandidateDirectories := map[string]bool{}
	for _, name := range []string{
		"finalityanchorwitnessrestorecontrollerpgv2",
		"finalityanchorwitnesspromotionenablepgv3",
	} {
		allowedCandidateDirectories[filepath.Clean(filepath.Join(repository, "internal", name))] = true
	}
	err = filepath.WalkDir(repository, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "vendor", "tests":
				return filepath.SkipDir
			}
			return nil
		}
		if allowedCandidateDirectories[filepath.Clean(filepath.Dir(path))] ||
			strings.HasSuffix(path, "_test.go") ||
			(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, marker := range forbidden {
			if strings.Contains(string(raw), marker) {
				t.Fatalf("restore re-enable activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func restoreCoreRenderExpressionV2(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return restoreCoreRenderExpressionV2(set, value.X) + "." + value.Sel.Name
	case *ast.ParenExpr:
		return restoreCoreRenderExpressionV2(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func restoreCorePackageDirectoryV2(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("restore core caller unavailable")
	}
	return filepath.Dir(file)
}
