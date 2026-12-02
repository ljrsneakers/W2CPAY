package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestDispatchProductionContractShapeAndCallgraphIsolationV2(t *testing.T) {
	files, fileSet, directory := productionASTDispatchV2(t)
	dispatch := requireFunctionDispatchV2(t, files, "Dispatch")
	if dispatch.Recv == nil || dispatch.Type.Params == nil || len(dispatch.Type.Params.List) != 2 ||
		renderDispatchV2(t, fileSet, dispatch.Type.Params.List[0].Type) != "context.Context" ||
		renderDispatchV2(t, fileSet, dispatch.Type.Params.List[1].Type) != "finalityanchorwitnessintentv2.CreationResultV2" ||
		dispatch.Type.Results == nil || len(dispatch.Type.Results.List) != 2 ||
		renderDispatchV2(t, fileSet, dispatch.Type.Results.List[0].Type) != "DispatchObservationV2" ||
		renderDispatchV2(t, fileSet, dispatch.Type.Results.List[1].Type) != "error" {
		t.Fatal("Dispatch must accept one CreationResult and return one sealed observation plus error")
	}
	calls := map[string]int{}
	positions := map[string]token.Pos{}
	ast.Inspect(dispatch.Body, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("Dispatch must not loop, retry, or spawn: %T", node)
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := renderDispatchV2(t, fileSet, call.Fun)
		calls[name]++
		if _, exists := positions[name]; !exists {
			positions[name] = call.Pos()
		}
		return true
	})
	if calls["permit.ConsumeV2"] != 1 || calls["dispatcher.store.WithCurrentEndpointForDispatch"] != 1 ||
		positions["permit.ConsumeV2"] >= positions["dispatcher.store.WithCurrentEndpointForDispatch"] {
		t.Fatalf("permit/source ordering calls=%v", calls)
	}
	if calls["client.dispatch"] != 1 || calls["context.WithoutCancel"] != 1 {
		t.Fatalf("trusted client/detached context calls=%v", calls)
	}

	concrete := requireFunctionDispatchV2(t, files, "dispatch")
	concreteCalls := map[string]int{}
	ast.Inspect(concrete.Body, func(node ast.Node) bool {
		switch node.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("concrete mutation dispatch must not loop, retry, or spawn: %T", node)
		}
		if call, ok := node.(*ast.CallExpr); ok {
			concreteCalls[renderDispatchV2(t, fileSet, call.Fun)]++
		}
		return true
	})
	if concreteCalls["client.client.Prepare"] != 1 || concreteCalls["client.client.Finalize"] != 1 ||
		concreteCalls["client.client.Resolve"] != 0 {
		t.Fatalf("concrete mutation call counts=%v", concreteCalls)
	}

	selector := requireTypeDispatchV2(t, files, "CurrentEndpointSelectorV2")
	for _, field := range []string{
		"DurableIntentSHA256", "IntentID", "EffectID", "PrincipalID", "WitnessNamespace",
		"Operation", "IdempotencyKey", "MutationRequestSHA256",
		"WitnessEndpointManifestSHA256", "WitnessPolicyRevision",
	} {
		if !structHasFieldDispatchV2(selector, field) {
			t.Fatalf("selector missing %s", field)
		}
	}
	observation := requireTypeDispatchV2(t, files, "DispatchObservationFieldsV2")
	for _, field := range []string{
		"DurableIntentSHA256", "IntentID", "EffectID", "PrincipalID", "StateNamespace",
		"Operation", "IdempotencyKey", "MutationRequestSHA256",
		"WitnessEndpointManifestSHA256", "WitnessPolicyRevision", "Completion", "CanonicalRecordRaw",
	} {
		if !structHasFieldDispatchV2(observation, field) {
			t.Fatalf("observation missing %s", field)
		}
	}
	tokenType := requireTypeDispatchV2(t, files, "callbackReturnV2")
	if !structHasFieldDispatchV2(tokenType, "token") {
		t.Fatal("callback return identity token must be non-zero-size")
	}

	validateRecord := requireFunctionDispatchV2(t, files, "validateObservationRecordV2")
	validationCalls := map[string]int{}
	ast.Inspect(validateRecord.Body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			validationCalls[renderDispatchV2(t, fileSet, call.Fun)]++
		}
		return true
	})
	for _, required := range []string{
		"finalityanchorexactledgerv2.ParseCanonicalRecordV2", "record.KeyV2",
		"record.OperationV2", "record.RequestSHA256V2", "record.VerificationInputsV2",
		"inputs.CanonicalRequestCopyV2", "finalityanchorexactresultv2.VerifyResponseAgainstRequest",
	} {
		if validationCalls[required] != 1 {
			t.Fatalf("record validation call %s=%d", required, validationCalls[required])
		}
	}

	for path, file := range files {
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if importPath == "database/sql" || strings.Contains(importPath, "workflow") ||
				strings.Contains(importPath, "witnessintentpg") || strings.Contains(importPath, "witnessadmission") {
				t.Fatalf("dispatch candidate imports forbidden production authority %q in %s", importPath, path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if ok && strings.HasSuffix(renderDispatchV2(t, fileSet, call.Fun), ".Resolve") {
				t.Fatalf("dispatch production code calls explicit Resolve in %s", path)
			}
			return true
		})
	}
	assertDispatchImportIsolationV2(t, directory)
}

func productionASTDispatchV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate dispatch AST test")
	}
	directory := filepath.Dir(source)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(directory, name)
		file, parseErr := parser.ParseFile(fileSet, path, nil, parser.ParseComments)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		files[path] = file
	}
	return files, fileSet, directory
}

func assertDispatchImportIsolationV2(t *testing.T, directory string) {
	t.Helper()
	repositoryRoot := filepath.Dir(filepath.Dir(directory))
	allowedDispatchImportDirectories := map[string]bool{
		filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessdispatchpgv2"):      true,
		filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessdispatchfencev2"):   true,
		filepath.Join(repositoryRoot, "internal", "finalityanchorwitnessdispatchfencepgv2"): true,
		filepath.Join(repositoryRoot, "internal", "finalityanchorwitnesshsmbrokerv3"):       true,
	}
	dispatchImport := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessdispatchv2"
	clientImport := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessclientv2"
	err := filepath.WalkDir(repositoryRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != repositoryRoot {
				switch entry.Name() {
				case ".git", "vendor", "node_modules", "tests":
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == directory {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(clientImport)) ||
			(bytes.Contains(raw, []byte(dispatchImport)) && !allowedDispatchImportDirectories[filepath.Dir(path)]) {
			t.Fatalf("production package bypasses isolated dispatch bridge: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func requireTypeDispatchV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || general.Tok != token.TYPE {
				continue
			}
			for _, spec := range general.Specs {
				value, ok := spec.(*ast.TypeSpec)
				if ok && value.Name.Name == name {
					return value
				}
			}
		}
	}
	t.Fatalf("type %s not found", name)
	return nil
}

func requireFunctionDispatchV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, file := range files {
		for _, declaration := range file.Decls {
			value, ok := declaration.(*ast.FuncDecl)
			if ok && value.Name.Name == name {
				return value
			}
		}
	}
	t.Fatalf("function %s not found", name)
	return nil
}

func structHasFieldDispatchV2(spec *ast.TypeSpec, name string) bool {
	value, ok := spec.Type.(*ast.StructType)
	if !ok || value.Fields == nil {
		return false
	}
	for _, field := range value.Fields.List {
		for _, candidate := range field.Names {
			if candidate.Name == name {
				return true
			}
		}
	}
	return false
}

func renderDispatchV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
