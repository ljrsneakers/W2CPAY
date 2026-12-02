package finalityanchorwitnesshafencev3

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

const haFenceCoreImportPathV3 = "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"

func TestHAFenceCoreSurfaceCallGraphAndConsumersRemainFrozenV3(t *testing.T) {
	directory := haFenceCorePackageDirectoryV3(t)
	set := token.NewFileSet()
	packages, err := parser.ParseDir(set, directory, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := packages["finalityanchorwitnesshafencev3"]
	if pkg == nil {
		t.Fatal("HA-fence core production package missing")
	}

	allowedImports := map[string]bool{
		"bytes": true, "crypto/sha256": true, "encoding/base64": true,
		"encoding/hex": true, "encoding/json": true, "errors": true,
		"regexp": true,
		"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2": true,
	}
	exportedFunctions := map[string]bool{}
	var create, parse *ast.FuncDecl
	for _, file := range pkg.Files {
		for _, imported := range file.Imports {
			path, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil || !allowedImports[path] {
				t.Fatalf("HA-fence core production import is not frozen: %q", path)
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if function.Recv == nil && ast.IsExported(function.Name.Name) {
				exportedFunctions[function.Name.Name] = true
			}
			switch function.Name.Name {
			case "NewEnvelopeV3":
				create = function
			case "ParseCanonicalEnvelopeV3":
				parse = function
			}
		}
	}
	if len(exportedFunctions) != 2 || !exportedFunctions["NewEnvelopeV3"] || !exportedFunctions["ParseCanonicalEnvelopeV3"] {
		t.Fatalf("HA-fence core exported functions=%v", exportedFunctions)
	}
	if create == nil || parse == nil {
		t.Fatal("HA-fence core canonical entry points missing")
	}

	haFenceCoreAssertCreateV3(t, set, create)
	haFenceCoreAssertParseV3(t, set, parse)
	haFenceCoreAssertConsumersV3(t, directory)
}

func haFenceCoreAssertCreateV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := haFenceCoreCallsV3(t, set, function)
	for name, want := range map[string]int{
		"finalityanchorexactresultv2.ParseCanonicalRequestV2": 1,
		"finalityanchorexactresultv2.MutationRequestSHA256":   1,
		"base64.RawURLEncoding.EncodeToString":                1,
		"json.Marshal":                                        1,
		"envelopeFromCanonicalV3":                             1,
	} {
		if calls[name] != want {
			t.Fatalf("HA-fence NewEnvelopeV3 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	haFenceCoreAssertOrderV3(t, positions, []string{
		"finalityanchorexactresultv2.ParseCanonicalRequestV2",
		"finalityanchorexactresultv2.MutationRequestSHA256",
		"base64.RawURLEncoding.EncodeToString", "json.Marshal", "envelopeFromCanonicalV3",
	})
}

func haFenceCoreAssertParseV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) {
	t.Helper()
	calls, positions := haFenceCoreCallsV3(t, set, function)
	for name, want := range map[string]int{
		"json.Valid":                                  1,
		"json.NewDecoder":                             1,
		"decoder.DisallowUnknownFields":               1,
		"decoder.Decode":                              1,
		"base64.RawURLEncoding.Strict":                1,
		"base64.RawURLEncoding.Strict().DecodeString": 1,
		"NewEnvelopeV3":                               1,
		"bytes.Equal":                                 1,
	} {
		if calls[name] != want {
			t.Fatalf("HA-fence ParseCanonicalEnvelopeV3 call count %s=%d want=%d", name, calls[name], want)
		}
	}
	haFenceCoreAssertOrderV3(t, positions, []string{
		"json.Valid", "json.NewDecoder", "decoder.DisallowUnknownFields", "decoder.Decode",
		"base64.RawURLEncoding.Strict().DecodeString", "NewEnvelopeV3", "bytes.Equal",
	})
}

func haFenceCoreCallsV3(t *testing.T, set *token.FileSet, function *ast.FuncDecl) (map[string]int, map[string]token.Pos) {
	t.Helper()
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(function.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			name := haFenceCoreRenderExpressionV3(set, value.Fun)
			calls[name]++
			if positions[name] == token.NoPos {
				positions[name] = value.Pos()
			}
		case *ast.GoStmt, *ast.ForStmt, *ast.RangeStmt:
			t.Fatalf("HA-fence core function %s retries or spawns: %T", function.Name.Name, value)
		}
		return true
	})
	return calls, positions
}

func haFenceCoreAssertOrderV3(t *testing.T, positions map[string]token.Pos, ordered []string) {
	t.Helper()
	for index := 1; index < len(ordered); index++ {
		if positions[ordered[index-1]] == token.NoPos || positions[ordered[index]] == token.NoPos || positions[ordered[index-1]] >= positions[ordered[index]] {
			t.Fatalf("HA-fence core call order drifted: %s !< %s", ordered[index-1], ordered[index])
		}
	}
}

func haFenceCoreAssertConsumersV3(t *testing.T, directory string) {
	t.Helper()
	repository := filepath.Dir(filepath.Dir(directory))
	allowed := map[string]bool{
		filepath.Join(repository, "internal", "finalityanchorwitnesshafencepgv3"):                             true,
		filepath.Join(repository, "internal", "finalityanchorwitnesshttpv2"):                                  true,
		filepath.Join(repository, "tests", "candidates", "finality_anchor_exact_ledger_pg_v2", "integration"): true,
	}
	forbidden := []byte(haFenceCoreImportPathV3)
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
			t.Fatalf("HA-fence core has an unauthorized production consumer: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	haFenceCoreAssertNotProductionActivatedV3(t, repository)
}

func haFenceCoreAssertNotProductionActivatedV3(t *testing.T, repository string) {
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
		t.Fatalf("HA fence cannot activate at release max %q", releaseMax)
	}

	forbidden := []string{
		"begin_fenced_key_v3",
		"advance_ha_fence_v3",
		"ha_fence_state_v3",
		"w2cpay_finality_anchor_witness_promotion_pg_v3",
		"internal/finalityanchorwitnesshafencepgv3",
		"internal/finalityanchorwitnesspromotionpgv3",
		"FenceExpectationV3",
		"FencedStoreV3",
		"NewFencedStoreV3",
		"beginFencedKeySQLV3",
		"load_generation_advance_authority_v3",
		"persist_generation_advance_receipt_v3",
		"resolve_generation_advance_v3",
		"witness_generation_keys_v3",
		"witness_generation_receipts_v3",
	}
	allowedCandidateDirectories := map[string]bool{
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorexactledgerpgv2")):      true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesshafencepgv3")):   true,
		filepath.Clean(filepath.Join(repository, "internal", "finalityanchorwitnesspromotionpgv3")): true,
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
				t.Fatalf("HA fence activated outside candidate: %s contains %q", path, marker)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func haFenceCoreRenderExpressionV3(set *token.FileSet, expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return haFenceCoreRenderExpressionV3(set, value.X) + "." + value.Sel.Name
	case *ast.CallExpr:
		return haFenceCoreRenderExpressionV3(set, value.Fun) + "()"
	case *ast.ParenExpr:
		return haFenceCoreRenderExpressionV3(set, value.X)
	}
	return set.Position(expression.Pos()).String()
}

func haFenceCorePackageDirectoryV3(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("HA-fence core caller unavailable")
	}
	return filepath.Dir(file)
}
