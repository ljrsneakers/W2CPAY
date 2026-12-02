package finalityanchorwitnessintentv2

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

func TestIntentCreationProductionContractShapeV2(t *testing.T) {
	files, fileSet, directory := productionASTIntentV2(t)
	create := requireFunctionIntentV2(t, files, "Create")
	if create.Recv == nil || create.Type.Params == nil || len(create.Type.Params.List) != 2 ||
		renderIntentV2(t, fileSet, create.Type.Params.List[0].Type) != "context.Context" ||
		renderIntentV2(t, fileSet, create.Type.Params.List[1].Type) != "IntentSpecV2" ||
		create.Type.Results == nil || len(create.Type.Results.List) != 1 ||
		renderIntentV2(t, fileSet, create.Type.Results.List[0].Type) != "CreationResultV2" {
		t.Fatal("Create must accept only context and sealed caller identity, and return one sealed result")
	}
	view := requireTypeIntentV2(t, files, "IntentSpecViewV2")
	for _, field := range []string{
		"IntentID", "EffectID", "PrincipalID", "StateNamespace", "Operation", "IdempotencyKey",
		"PrincipalBindingSHA256", "MutationRequestSHA256", "CanonicalRequestRaw",
	} {
		if !structHasFieldIntentV2(view, field) {
			t.Fatalf("intent comparator view missing %s", field)
		}
	}
	createCalls := map[string]int{}
	ast.Inspect(create.Body, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.CallExpr:
			createCalls[renderIntentV2(t, fileSet, value.Fun)]++
		case *ast.ForStmt, *ast.RangeStmt, *ast.GoStmt:
			t.Fatalf("Create must not retry, loop, or spawn: %T", value)
		}
		return true
	})
	for name, want := range map[string]int{
		"creator.store.WithLinearizableIntentCreation": 1,
		"tx.LoadCurrentIntentAuthorityForUpdate":       1,
		"tx.InsertOrLoadResolveOnlyIntent":             1,
	} {
		if createCalls[name] != want {
			t.Fatalf("Create call count %s=%d want=%d", name, createCalls[name], want)
		}
	}

	store := requireTypeIntentV2(t, files, "TransactionalStoreV2")
	storeInterface, ok := store.Type.(*ast.InterfaceType)
	if !ok || interfaceMethodIntentV2(storeInterface, "WithLinearizableIntentCreation") == nil {
		t.Fatal("TransactionalStoreV2 must expose one linearizable creation transaction")
	}
	tx := requireTypeIntentV2(t, files, "TransactionV2")
	txInterface, ok := tx.Type.(*ast.InterfaceType)
	if !ok || interfaceMethodIntentV2(txInterface, "LoadCurrentIntentAuthorityForUpdate") == nil ||
		interfaceMethodIntentV2(txInterface, "InsertOrLoadResolveOnlyIntent") == nil {
		t.Fatal("TransactionV2 must load protected authority then insert-or-load exact intent")
	}

	manifest := requireTypeIntentV2(t, files, "EndpointManifestFieldsV2")
	for _, field := range []string{
		"HTTPSAuthority", "ServerName", "ALPN", "ServerSPKISHA256", "ServerCABundleSHA256",
		"ServerCAGeneration", "ClientPrincipalID", "ClientCertificateSPKISHA256",
		"ClientSPKIMappingGeneration", "WitnessNamespace", "WitnessPolicySHA256",
		"PreparePath", "FinalizePath", "ResolvePath",
	} {
		if !structHasFieldIntentV2(manifest, field) {
			t.Fatalf("endpoint manifest missing %s", field)
		}
	}
	authority := requireTypeIntentV2(t, files, "ProtectedIntentAuthorityFieldsV2")
	for _, field := range []string{
		"PrincipalID", "AuthorizedEffectID", "AuthorizedStateNamespace",
		"AuthorizedPrincipalBindingSHA256", "AllowedOperation", "AuthorizedIdempotencyKey",
		"AuthorizedMutationRequestSHA256", "CurrentPolicyRevision",
		"CurrentWitnessPolicySHA256", "EndpointManifest",
	} {
		if !structHasFieldIntentV2(authority, field) {
			t.Fatalf("protected authority missing %s", field)
		}
	}
	durable := requireTypeIntentV2(t, files, "durableIntentDocumentV2")
	for _, field := range []string{
		"Phase", "IntentID", "EffectID", "PrincipalID", "StateNamespace", "Operation",
		"IdempotencyKey", "MutationRequestSHA256", "MutationRequestBase64",
		"WitnessEndpointManifestSHA256", "WitnessPolicyRevision",
	} {
		if !structHasFieldIntentV2(durable, field) {
			t.Fatalf("durable intent missing %s", field)
		}
	}

	permitState := requireTypeIntentV2(t, files, "dispatchPermitStateV2")
	if !structHasFieldIntentV2(permitState, "consumed") {
		t.Fatal("dispatch permit lacks shared atomic spent state")
	}
	consume := requireFunctionIntentV2(t, files, "ConsumeV2")
	if consume.Recv == nil || (consume.Type.Params != nil && len(consume.Type.Params.List) != 0) ||
		consume.Type.Results == nil || len(consume.Type.Results.List) != 1 ||
		renderIntentV2(t, fileSet, consume.Type.Results.List[0].Type) != "error" {
		t.Fatal("ConsumeV2 must release no raw material and return only error")
	}
	compareAndSwapCalls := 0
	ast.Inspect(consume.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if ok && strings.HasSuffix(renderIntentV2(t, fileSet, call.Fun), ".CompareAndSwap") {
			compareAndSwapCalls++
		}
		return true
	})
	if compareAndSwapCalls != 1 {
		t.Fatalf("ConsumeV2 CompareAndSwap calls=%d want=1", compareAndSwapCalls)
	}

	databaseSQLImport := "database/" + "sql"
	for path, file := range files {
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if importPath == "net" || strings.HasPrefix(importPath, "net/") || importPath == "time" ||
				importPath == databaseSQLImport || strings.HasPrefix(importPath, databaseSQLImport+"/") ||
				strings.Contains(importPath, "workflow") || strings.Contains(importPath, "witnessclient") ||
				strings.Contains(importPath, "witnesshttp") || strings.Contains(importPath, "witnessadmission") {
				t.Fatalf("intent candidate imports forbidden authority %q in %s", importPath, path)
			}
		}
	}
	assertNoProductionImportIntentV2(t, directory)
}

func productionASTIntentV2(t *testing.T) (map[string]*ast.File, *token.FileSet, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate intent AST test")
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

func assertNoProductionImportIntentV2(t *testing.T, directory string) {
	t.Helper()
	internalRoot := filepath.Dir(directory)
	allowedCandidateDirectories := map[string]bool{
		filepath.Join(internalRoot, "finalityanchorwitnessintentpgv2"):                   true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchv2"):                   true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchpgv2"):                 true,
		filepath.Join(internalRoot, "finalityanchorwitnessdispatchfencepgv2"):            true,
		filepath.Join(internalRoot, "finalityanchorwitnesscredentialrotationv2"):         true,
		filepath.Join(internalRoot, "finalityanchorwitnesscredentialrotationpgv2"):       true,
		filepath.Join(internalRoot, "finalityanchorwitnesscredentialrotationwriterpgv2"): true,
		filepath.Join(internalRoot, "finalityanchorwitnessadmissionpgv2"):                true,
		filepath.Join(internalRoot, "finalityanchorwitnesshsmbrokerv3"):                  true,
		filepath.Join(internalRoot, "finalityanchorwitnesshsmbrokerhttpv3"):              true,
	}
	allowedExactPaidProductionFiles := map[string]bool{
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_mechanics.go"):         true,
		filepath.Join(internalRoot, "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_source_projection.go"): true,
	}
	forbidden := "github.com/w2cpay/w2c-crypto-pay/internal/" + "finalityanchorwitnessintentv2"
	err := filepath.WalkDir(internalRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || allowedExactPaidProductionFiles[path] ||
			filepath.Dir(path) == directory || allowedCandidateDirectories[filepath.Dir(path)] {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("production package imports isolated intent candidate: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func requireTypeIntentV2(t *testing.T, files map[string]*ast.File, name string) *ast.TypeSpec {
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

func requireFunctionIntentV2(t *testing.T, files map[string]*ast.File, name string) *ast.FuncDecl {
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

func interfaceMethodIntentV2(value *ast.InterfaceType, name string) ast.Expr {
	if value == nil || value.Methods == nil {
		return nil
	}
	for _, field := range value.Methods.List {
		if len(field.Names) == 1 && field.Names[0].Name == name {
			return field.Type
		}
	}
	return nil
}

func structHasFieldIntentV2(spec *ast.TypeSpec, name string) bool {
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

func renderIntentV2(t *testing.T, fileSet *token.FileSet, node any) string {
	t.Helper()
	var output bytes.Buffer
	if err := format.Node(&output, fileSet, node); err != nil {
		t.Fatal(err)
	}
	return output.String()
}
